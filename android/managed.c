// SPDX-License-Identifier: GPL-2.0-or-later
/* See managed.h. */
#define _GNU_SOURCE
#define pr_fmt(...) "config: " __VA_ARGS__
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include "address.h"
#include "apps.h"
#include "conf.h"
#include "lex.h"
#include "managed.h"
#include "bpf/android.h"
#include "lib/compiler.h"
#include "lib/log.h"

const char *const list_words[LISTS] = { "block", "lan-only", "direct",
					"proxy" };

/* AID_DNS, as netd: it tries encrypted queries first, see README.md */
#define DNS_REJECT_TEXT "uid(1051) && dport(853, 443) -> reject"
#define LAN_TEXT "daddr(@private) -> " OUT_DIRECT
#define EXEMPT_TEXT "system(essential) -> " OUT_DIRECT
/* what stood there until v0.1.0-171, as the last one */
#define SYSTEM_TEXT "uid(0-9999) -> " OUT_DIRECT

/* the rules, in their order; final comes after them */
static const struct {
	const char *text;
	int kind;
} shape[] = {
	{ "app(@block) -> reject", RULE_APP },
	{ "app(@lan-only) -> lan-only", RULE_APP },
	{ DNS_REJECT_TEXT, RULE_DNS },
	{ EXEMPT_TEXT, RULE_EXEMPT },
	{ LAN_TEXT, RULE_LAN },
	{ "app(@direct) -> " OUT_DIRECT, RULE_APP },
	{ "app(@proxy) -> " OUT_PROXY, RULE_APP },
};
#define SHAPE (ARRAY_SIZE(shape))

const char *managed_list(int list)
{
	static char path[sizeof(CONF_DIR) + 32];

	snprintf(path, sizeof(path), CONF_DIR "/%s.list", list_words[list]);
	return path;
}

/* What a new file has that the one before does not say. */
#define UPLINKS "wlan*, rmnet_data*, v4-*, eth*"
#define PRIVATE "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7"
#define CACHE 4096

/* What this program itself had put on the list for direct until v0.1.0-171. */
static const char *const was_needed[] = {
	"com.google.android.captiveportallogin",
	"com.android.captiveportallogin",
	"com.qualcomm.qti.cne",
	"vendor.qti.iwlan",
	"com.qti.phone",
	"com.qti.xdivert",
	"org.codeaurora.ims",
	"com.qualcomm.qcrilmsgtunnel",
};

/* but for the spaces */
static bool same(const char *a, const char *b)
{
	for (;; a++, b++) {
		while (*a == ' ')
			a++;
		while (*b == ' ')
			b++;
		if (*a != *b)
			return false;
		if (!*a)
			return true;
	}
}

int managed_kind(const struct conf *c, int route, int *set)
{
	const __u64 match = c->routes[route].match;
	size_t i;

	*set = -1;
	if (!match)
		return RULE_FINAL;
	if (!route && c->client_uid)
		return RULE_OWN;
	for (i = 0; i < c->napp_sets; i++) {
		if (match & (match - 1) || !(c->app_sets[i].bits & match))
			continue;
		*set = i;
		return RULE_APP;
	}
	for (i = 0; i < SHAPE; i++)
		if (shape[i].kind != RULE_APP &&
		    same(c->route_text[route], shape[i].text))
			return shape[i].kind;
	return RULE_CONF;
}

/* before: as it was until v0.1.0-171 */
static bool shaped(const struct conf *c, bool before)
{
	const int proxy = conf_find_out(c, OUT_PROXY),
		  direct = conf_find_out(c, OUT_DIRECT);
	const __u8 last = c->routes[c->nroutes - 1].out;
	const char *text;
	size_t next = 0;
	int i;

	for (i = 0; i < c->nroutes && next < SHAPE + before; i++) {
		if (before && shape[next].kind == RULE_EXEMPT)
			next++;
		text = next < SHAPE ? shape[next].text : SYSTEM_TEXT;
		next += same(c->route_text[i], text);
	}
	return next == SHAPE + before && proxy >= 0 &&
	       c->outs[proxy].shadowsocks && direct >= 0 &&
	       !c->outs[direct].port && (last == proxy || last == direct);
}

bool managed(const struct conf *c)
{
	return shaped(c, false);
}

bool managed_before(const struct conf *c)
{
	return shaped(c, true);
}

int managed_server(const struct conf *c)
{
	int i, found = -1;

	if (managed(c))
		return conf_find_out(c, OUT_PROXY);
	for (i = 0; i < c->nouts; i++) {
		if (!c->outs[i].shadowsocks)
			continue;
		if (found >= 0)
			return -1;
		found = i;
	}
	return found;
}

bool managed_default_proxy(const struct conf *c)
{
	const __u8 last = c->routes[c->nroutes - 1].out;

	return last < OUT_MAX && c->outs[last].shadowsocks;
}

/* The apps of a rule that asks for nothing else. */
static bool only_apps(const struct conf *c, __u64 match)
{
	size_t i;

	if (!match || match & (match - 1) || match == c->essential)
		return false;
	for (i = 0; i < c->napps; i++)
		if (c->apps[i].bits & match)
			return true;
	for (i = 0; i < c->napp_sets; i++)
		if (c->app_sets[i].bits & match)
			return true;
	return false;
}

/* dport(53) -> hijack */
static bool takes_queries(const struct conf *c)
{
	const __u64 match = c->dns[0].match;
	size_t i;
	int n = 0;

	if (c->ndns != 1 || c->dns[0].out != DNS_HIJACK || match & (match - 1))
		return false;
	for (i = 0; i < c->nports; i++) {
		if (!(c->ports[i].bits & match))
			continue;
		if (c->ports[i].lo != 53 || c->ports[i].hi != 53)
			return false;
		n++;
	}
	return n;
}

bool managed_can(const struct conf *c)
{
	int i, kind, set;

	if (managed_server(c) < 0 || c->nouts != 2 || !takes_queries(c))
		return false;
	for (i = 0; i < c->nroutes; i++) {
		kind = managed_kind(c, i, &set);
		if (kind == RULE_FINAL ?
			    c->routes[i].out == OUT_REJECT :
			    kind == RULE_CONF &&
				    !same(c->route_text[i], SYSTEM_TEXT) &&
				    !only_apps(c, c->routes[i].match))
			return false;
	}
	return true;
}

static void put_private(FILE *f, const struct conf *was)
{
	size_t i;

	/* one that can be written so has no others */
	for (i = 0; was && i < was->nnets; i++)
		fprintf(f, " %s/%u", ip_str(&was->nets[i].net.ip),
			was->nets[i].net.len);
	if (!i)
		fputs(" " PRIVATE, f);
}

static void put_resolvers(FILE *f, const struct conf_out *o, const char *other)
{
	int i;

	fputs("\t\tdns = ", f);
	if (!o || !o->ndns)
		fputs(o && !o->original ? "none" : other, f);
	for (i = 0; o && i < o->ndns; i++)
		fprintf(f, is_v4(&o->dns[i].ip) ? "%s%s:%u" : "%s[%s]:%u",
			i ? ", " : "", ip_str(&o->dns[i].ip),
			ntohs(o->dns[i].port));
	fputc('\n', f);
}

/* For the client. One that is known could be looked for by an app: the port is as one
 * that nobody has, but it cannot be bound. The kernel picks from the same range for
 * every connection.
 */
static const char *a_port(void)
{
	struct sockaddr_in6 at = { .sin6_family = AF_INET6 };
	socklen_t len = sizeof(at);
	static char text[8];
	int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (fd < 0 || bind(fd, (const void *)&at, sizeof(at)) ||
	    getsockname(fd, (void *)&at, &len))
		die("no port: %s", strerror(errno));
	close(fd);
	snprintf(text, sizeof(text), "%u", ntohs(at.sin6_port));
	return text;
}

char *managed_new(const struct conf *was, const struct server *server,
		  bool proxy)
{
	const struct conf_out *p = NULL, *d = NULL;
	char *text = NULL;
	size_t size, i;
	FILE *f = open_memstream(&text, &size);

	if (!f)
		die("out of memory");
	if (was) {
		p = &was->outs[managed_server(was)];
		d = &was->outs[!managed_server(was)];
	}
	fputs("# The app of the phone changes this file, and it can be changed by hand: it needs\n"
	      "# the rules that are here, in this order, and others may stand between them.\n"
	      "global {\n\tnot-ready = reject\n\tuplink = ",
	      f);
	for (i = 0; was && i < was->nuplinks; i++)
		fprintf(f, "%s%s", i ? ", " : "", was->uplinks[i]);
	fprintf(f, "%s\n\tdns-cache = %u\n", was ? "" : UPLINKS,
		was && was->dns_cache ? was->dns_cache : CACHE);
	if (was && was->log_level != LOG_INFO)
		fprintf(f, "\tlog-level = %s\n",
			log_levels[was->log_level - LOG_ERR]);
	fputs("}\n\noutbound {\n\t" OUT_DIRECT " {\n\t\ttype = direct\n", f);
	put_resolvers(f, d, "original");
	fprintf(f,
		"\t}\n\t" OUT_PROXY " {\n\t\ttype = shadowsocks\n"
		"\t\tserver = %s\n\t\tserver_port = %s\n"
		"\t\tserver_resolver = " OUT_DIRECT "\n\t\tkey = %s\n"
		"\t\tport = %s\n",
		server->host, server->port, server->key, a_port());
	put_resolvers(f, p, "1.1.1.1");
	fputs("\t}\n}\n\nset {\n\tipset private {", f);
	put_private(f, was);
	fputs(" }\n", f);
	for (i = 0; i < LISTS; i++)
		fprintf(f, "\tapp %s { file(%s.list) }\n", list_words[i],
			list_words[i]);
	fputs("}\n\ndns {\n\tdport(53) -> hijack\n}\n\nroute {\n", f);
	for (i = 0; i < SHAPE; i++)
		fprintf(f, "\t%s\n", shape[i].text);
	fprintf(f, "\tfinal -> %s\n}\n", proxy ? OUT_PROXY : OUT_DIRECT);
	if (fclose(f))
		die("out of memory");
	return text;
}

/* Where the word is that follows name in this block, or in the section itself if
 * block is NULL. The text has been read without a mistake.
 */
static const char *find(const char *text, const char *section,
			const char *block, const char *name)
{
	bool in_section = false, in_block = !block;
	const int inside = block ? 2 : 1;
	int depth = 0;

	for (lex_start(CONF_PATH, text); lex.tok != T_END; lex_next()) {
		depth += (lex.tok == T_OPEN) - (lex.tok == T_CLOSE);
		if (lex.tok != T_WORD)
			continue;
		if (!depth)
			in_section = lex_is(section);
		else if (in_section && in_block && depth == inside &&
			 lex_is(name))
			break;
		else if (block && depth == 1)
			in_block = lex_is(block);
	}
	lex_next();
	lex_next();
	if (lex.tok != T_WORD)
		die(CONF_PATH ": no %s", name);
	return lex.from;
}

static char *put(char *text, const char *section, const char *block,
		 const char *name, const char *value)
{
	const char *at = find(text, section, block, name);
	char *with;

	if (asprintf(&with, "%.*s%s%s", (int)(at - text), text, value,
		     at + strlen(lex.word)) < 0)
		die("out of memory");
	free(text);
	return with;
}

char *managed_edit(char *text, const struct server *server, bool proxy)
{
	if (server) {
		text = put(text, "outbound", OUT_PROXY, "server", server->host);
		text = put(text, "outbound", OUT_PROXY, "server_port",
			   server->port);
		text = put(text, "outbound", OUT_PROXY, "key", server->key);
		text = put(text, "outbound", OUT_PROXY, "port", a_port());
	}
	return put(text, "route", NULL, "final",
		   proxy ? OUT_PROXY : OUT_DIRECT);
}

/* Line for line: others may stand between those that change. */
char *managed_renewed(const char *text)
{
	char *with = NULL, *line;
	size_t size, len;
	FILE *f = open_memstream(&with, &size);
	bool old;

	if (!f)
		die("out of memory");
	for (; *text; text += len) {
		len = strcspn(text, "\n");
		line = strndup(text + strspn(text, " \t"),
			       len - strspn(text, " \t"));
		if (!line)
			die("out of memory");
		len += text[len] == '\n';
		old = same(line, SYSTEM_TEXT);
		if (!old)
			fwrite(text, 1, len, f);
		if (same(line, DNS_REJECT_TEXT))
			fputs("\t" EXEMPT_TEXT "\n", f);
		free(line);
	}
	if (fclose(f))
		die("out of memory");
	return with;
}

struct importing {
	void (*each)(void *ctx, int list, const char *name, int user);
	void *ctx;
	int list;
	bool before; /* it is of a version that had was_needed */
};

static bool of_before(const struct importing *to, const char *name)
{
	size_t i;

	if (!to->before || to->list != LIST_DIRECT)
		return false;
	for (i = 0; i < ARRAY_SIZE(was_needed); i++)
		if (!strcmp(was_needed[i], name))
			return true;
	return false;
}

/* The directories of the users of the phone, which can be read before the first one
 * has unlocked it: Environment.getDataUserDeDirectory().
 */
#define USERS "/data/user_de"

static void import(void *ctx, const struct app_bits *app)
{
	const struct importing *to = ctx;
	struct dirent *e;
	char path[400];
	DIR *users;

	if (of_before(to, app->name))
		return;
	if (app->user >= 0) {
		to->each(to->ctx, to->list, app->name, app->user);
		return;
	}
	to->each(to->ctx, to->list, app->name, 0);
	users = opendir(USERS);
	while (users && (e = readdir(users))) {
		if (!isdigit((unsigned char)e->d_name[0]) ||
		    !strcmp(e->d_name, "0"))
			continue;
		snprintf(path, sizeof(path), USERS "/%.16s/%s", e->d_name,
			 app->name);
		if (!access(path, F_OK))
			to->each(to->ctx, to->list, app->name, atoi(e->d_name));
	}
	if (users)
		closedir(users);
}

void managed_import(const struct conf *was,
		    void (*each)(void *ctx, int list, const char *name,
				 int user),
		    void *ctx)
{
	struct importing to = { .each = each, .ctx = ctx };
	struct app_set set = {};
	const struct rule *r;
	size_t i;

	for (; !was && to.list < LISTS; to.list++) {
		set.file = (char *)managed_list(to.list);
		apps_in(&set, import, &to);
	}
	if (!was)
		return;
	for (i = 0; i < (size_t)was->nroutes; i++)
		to.before |= same(was->route_text[i], SYSTEM_TEXT);
	for (r = was->routes; r < was->routes + was->nroutes; r++) {
		if (!only_apps(was, r->match))
			continue;
		to.list = r->out == OUT_REJECT	 ? LIST_BLOCK :
			  r->out == OUT_LAN_ONLY ? LIST_LAN :
			  was->outs[r->out].port ? LIST_PROXY :
						   LIST_DIRECT;
		for (i = 0; i < was->napps; i++)
			if (was->apps[i].bits & r->match)
				import(&to, &was->apps[i]);
		for (i = 0; i < was->napp_sets; i++)
			if (was->app_sets[i].bits & r->match)
				apps_in(&was->app_sets[i], import, &to);
	}
}
