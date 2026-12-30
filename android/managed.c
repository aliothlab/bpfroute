// SPDX-License-Identifier: GPL-2.0-or-later
/* See managed.h. */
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
#include "platform.h"
#include "bpf/android.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/strscpy.h"

const char *const list_words[LISTS] = { "no-network", "block", "lan-only",
					"direct", "proxy" };

/* In automatic mode, the system tries encrypted DNS first, see configuration.md.
 * With a host name in Private DNS, its queries are routed like other system
 * traffic.
 */
#define DNS_REJECT_TEXT "private-dns(automatic) && dport(853, 443) -> reject"
/* up to v0.1.0-197, regardless of the setting */
#define DNS_BEFORE_TEXT "uid(1051) && dport(853, 443) -> reject"
#define EXEMPT_TEXT "system(essential) -> " OUT_DIRECT
/* optional */
#define LAN_TEXT "daddr(@lan) -> " OUT_DIRECT
/* up to v0.1.0-180, always present, with a separate set */
#define LAN_BEFORE_TEXT "daddr(@private) -> " OUT_DIRECT
/* up to v0.1.0-171, last rule before final */
#define SYSTEM_TEXT "uid(0-9999) -> " OUT_DIRECT

#define BLOCK_TEXT "app(@block) -> reject"
#define LAN_ONLY_TEXT "app(@lan-only) -> lan-only"
#define DIRECT_TEXT "app(@direct) -> " OUT_DIRECT
#define PROXY_TEXT "app(@proxy) -> " OUT_PROXY

/* rules in the required order, followed by final */
static const char *const shape[] = {
	BLOCK_TEXT, LAN_ONLY_TEXT, DNS_REJECT_TEXT, EXEMPT_TEXT, DIRECT_TEXT,
	PROXY_TEXT, NULL
};

static const char *const shape_197[] = {
	BLOCK_TEXT, LAN_ONLY_TEXT, DNS_BEFORE_TEXT, EXEMPT_TEXT, DIRECT_TEXT,
	PROXY_TEXT, NULL
};

static const char *const shape_180[] = { BLOCK_TEXT,	  LAN_ONLY_TEXT,
					 DNS_BEFORE_TEXT, EXEMPT_TEXT,
					 LAN_BEFORE_TEXT, DIRECT_TEXT,
					 PROXY_TEXT,	  NULL };

static const char *const shape_171[] = { BLOCK_TEXT,	  LAN_ONLY_TEXT,
					 DNS_BEFORE_TEXT, LAN_BEFORE_TEXT,
					 DIRECT_TEXT,	  PROXY_TEXT,
					 SYSTEM_TEXT,	  NULL };

static const struct {
	const char *text;
	int kind;
} kinds[] = {
	{ DNS_REJECT_TEXT, RULE_DNS }, { DNS_BEFORE_TEXT, RULE_DNS },
	{ EXEMPT_TEXT, RULE_EXEMPT },  { LAN_TEXT, RULE_LAN },
	{ LAN_BEFORE_TEXT, RULE_LAN },
};

const char *managed_list(int list)
{
	static char path[sizeof(CONF_DIR) + 32];

	snprintf(path, sizeof(path), CONF_DIR "/%s.list", list_words[list]);
	return path;
}

/* First lines of the file. In files with the previous header, the rule for the
 * LAN was not added by the user.
 */
#define FORMAT \
	"# Format 2, by the app of the phone. It can be changed by hand: it needs"
#define FORMAT_BEFORE \
	"# The app of the phone changes this file, and it can be changed by hand: it needs"
#define FORMAT_REST \
	"# the rules that are here, in this order, and others may stand between them."

/* Defaults for a new file. */
#define UPLINKS "wlan*, rmnet_data*, v4-*, eth*"
/* Addresses that are only valid in the local network (RFC 1918, 4193, 3927 and
 * 4291), and multicast and broadcast. They cannot be reached through a proxy.
 */
#define PRIVATE "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7"
#define LAN \
	PRIVATE " 169.254.0.0/16 fe80::/10 224.0.0.0/4 255.255.255.255 ff00::/8"
#define LAN_SET "ipset lan { " LAN " }"
#define CACHE 4096

/* Apps that were on the direct list by default up to v0.1.0-171. */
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

/* compare without spaces */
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
	for (i = 0; i < ARRAY_SIZE(kinds); i++)
		if (same(c->route_text[route], kinds[i].text))
			return kinds[i].kind;
	return RULE_CONF;
}

static bool shaped(const struct conf *c, const char *const *text)
{
	const int proxy = conf_find_out(c, OUT_PROXY),
		  direct = conf_find_out(c, OUT_DIRECT);
	const __u8 last = c->routes[c->nroutes - 1].out;
	int i;

	for (i = 0; i < c->nroutes && *text; i++)
		text += same(c->route_text[i], *text);
	return !*text && proxy >= 0 && c->outs[proxy].shadowsocks &&
	       direct >= 0 && !c->outs[direct].port &&
	       (last == proxy || last == direct);
}

bool managed(const struct conf *c)
{
	return shaped(c, shape);
}

/* Iterate over the lines of a text, without leading whitespace. Returns false
 * at the end.
 */
static bool each_line(const char **text, const char **from, char **line)
{
	size_t len;

	free(*line);
	*line = NULL;
	if (!**text)
		return false;
	*from = *text;
	len = strcspn(*text, "\n");
	*line = strndup(*text, len);
	if (!*line)
		die("out of memory");
	*text += len + ((*text)[len] == '\n');
	return true;
}

/* Same as same(), also ignoring leading tabs. */
static bool is_line(const char *line, const char *what)
{
	return same(line + strspn(line, " \t"), what);
}

/* Whether the text contains a line. With part, whether it contains another line
 * with that part.
 */
static bool has(const char *text, const char *what, const char *part)
{
	const char *from;
	char *line = NULL;
	bool found = false;

	while (each_line(&text, &from, &line))
		found |= is_line(line, what) ? !part :
					       part && strstr(line, part);
	return found;
}

bool managed_before(const struct conf *c, const char *text)
{
	return shaped(c, shape_171) || shaped(c, shape_197) ||
	       (shaped(c, shape_180) && !has(text, FORMAT, NULL));
}

bool managed_written(const char *path)
{
	char line[256];
	FILE *f = fopen(path, "re");
	bool written = f && fgets(line, sizeof(line), f) &&
		       (is_line(line, FORMAT "\n") ||
			is_line(line, FORMAT_BEFORE "\n"));

	if (f)
		fclose(f);
	return written;
}

bool managed_lan(const struct conf *c)
{
	int i, set;

	for (i = 0; i < c->nroutes; i++)
		if (managed_kind(c, i, &set) == RULE_LAN)
			return true;
	return false;
}

const char *managed_proxy_dns(const struct conf *c)
{
	const int server = managed_server(c);

	return server < 0 || !c->outs[server].ndns ?
		       NULL :
		       ip_str(&c->outs[server].dns[0].ip);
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

/* Index of the outbound that resolves the name of the server, or -1. */
static int resolver_of(const struct conf *c, int out)
{
	return out < 0 ? -1 : conf_find_out(c, c->outs[out].resolver);
}

/* Index of the direct outbound, or -1 if there are several. */
static int direct_of(const struct conf *c)
{
	const int server = managed_server(c), resolver = resolver_of(c, server),
		  bootstrap = resolver_of(c, resolver);
	int i, found = -1;

	for (i = 0; i < c->nouts; i++) {
		if (i == server || (i == resolver && c->nouts > 2) ||
		    (i == bootstrap && c->nouts > 3))
			continue;
		if (found >= 0)
			return -1;
		found = i;
	}
	return found;
}

static const struct conf_out *out_at(const struct conf *c, int i)
{
	return i < 0 ? NULL : &c->outs[i];
}

void managed_says(const struct conf *c, struct server *server)
{
	const struct conf_out *o = &c->outs[managed_server(c)], *asks, *knows;
	const int resolver = o->host ? resolver_of(c, managed_server(c)) : -1;

	*server = (struct server){ .key = o->key };
	snprintf(server->host, sizeof(server->host), "%s",
		 o->host ?: ip_str(&o->server.ip));
	snprintf(server->port, sizeof(server->port), "%u",
		 ntohs(o->server.port));
	asks = out_at(c, resolver);
	knows = out_at(c, resolver_of(c, resolver));
	if (asks && (asks->url || asks->ndns))
		strscpy(server->dns, asks->url ?: ip_str(&asks->dns[0].ip),
			sizeof(server->dns));
	if (knows && knows->ndns)
		strscpy(server->dns_resolver, ip_str(&knows->dns[0].ip),
			sizeof(server->dns_resolver));
}

/* Whether a rule only consists of app conditions. */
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

/* whether dns consists of dport(53) -> hijack */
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

	if (managed_server(c) < 0 || direct_of(c) < 0 || !takes_queries(c))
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

/* Additional addresses that the user has added to the set. */
static void put_others(FILE *f, const struct conf *was)
{
	const char *ip;
	size_t i;

	for (i = 0; was && i < was->nnets; i++) {
		ip = ip_str(&was->nets[i].net.ip);
		if (!strstr(LAN, ip))
			fprintf(f, " %s/%u", ip, was->nets[i].net.len);
	}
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

/* Select a random port for the client. With a fixed port, apps could detect the
 * client: connections are refused, but the port cannot be bound. The kernel
 * assigns ports from the same range to outgoing connections.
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

/* Whether the server name needs a separate outbound for its resolver. d:
 * outbound OUT_DIRECT, or NULL if it is created.
 */
static bool needs_resolver(const struct server *server,
			   const struct conf_out *d)
{
	return *server->dns || (d && !d->original);
}

/* Write that outbound, and another one for the host name of the resolver if
 * necessary.
 */
static void put_resolver(FILE *f, const struct server *server,
			 const struct conf_out *d)
{
	const char *host = platform_resolver(server->dns);
	const bool named = host && !ip_parse(host, &(struct ip){}),
		   other = *server->dns_resolver || (d && !d->original);

	fprintf(f, "\t" OUT_RESOLVER " {\n\t\ttype = direct\n\t\tdns = %s\n",
		*server->dns ? server->dns : "original");
	if (named)
		fprintf(f, "\t\tserver_resolver = %s\n",
			other ? OUT_BOOTSTRAP : OUT_DIRECT);
	fputs("\t}\n", f);
	if (named && other)
		fprintf(f,
			"\t" OUT_BOOTSTRAP
			" {\n\t\ttype = direct\n\t\tdns = %s\n\t}\n",
			*server->dns_resolver ? server->dns_resolver :
						"original");
}

static void put_global(FILE *f, const struct conf *was)
{
	size_t i;

	fputs("global {\n\tnot-ready = reject\n\tuplink = ", f);
	for (i = 0; was && i < was->nuplinks; i++)
		fprintf(f, "%s%s", i ? ", " : "", was->uplinks[i]);
	fprintf(f, "%s\n\tdns-cache = %u\n", was ? "" : UPLINKS,
		was && was->dns_cache ? was->dns_cache : CACHE);
	if (was && was->log_level != LOG_INFO)
		fprintf(f, "\tlog-level = %s\n",
			log_levels[was->log_level - LOG_ERR]);
	fputs("}\n", f);
}

static void put_routes(FILE *f, const struct common *common)
{
	size_t i;

	fputs("route {\n", f);
	for (i = 0; shape[i]; i++)
		fprintf(f, "\t%s\n%s", shape[i],
			common->lan && !strcmp(shape[i], EXEMPT_TEXT) ?
				"\t" LAN_TEXT "\n" :
				"");
	fprintf(f, "\tfinal -> %s\n}\n",
		common->proxy ? OUT_PROXY : OUT_DIRECT);
}

char *managed_new(const struct conf *was, const struct server *server,
		  const struct common *common)
{
	const struct conf_out *p = NULL, *d = NULL;
	char *text = NULL;
	size_t size, i;
	FILE *f = open_memstream(&text, &size);

	if (!f)
		die("out of memory");
	if (was) {
		p = out_at(was, managed_server(was));
		d = out_at(was, direct_of(was));
	}
	fputs(FORMAT "\n" FORMAT_REST "\n", f);
	put_global(f, was);
	fputs("\noutbound {\n\t" OUT_DIRECT " {\n\t\ttype = direct\n", f);
	put_resolvers(f, d, "original");
	fprintf(f,
		"\t}\n\t" OUT_PROXY " {\n\t\ttype = shadowsocks\n"
		"\t\tserver = %s\n\t\tserver_port = %s\n"
		"\t\tserver_resolver = %s\n\t\tkey = %s\n\t\tport = %s\n",
		server->host, server->port,
		needs_resolver(server, d) ? OUT_RESOLVER : OUT_DIRECT,
		server->key, a_port());
	put_resolvers(f, p, common->dns);
	fputs("\t}\n", f);
	if (needs_resolver(server, d))
		put_resolver(f, server, d);
	fputs("}\n\nset {\n", f);
	if (common->lan) {
		fputs("\tipset lan { " LAN, f);
		put_others(f, was);
		fputs(" }\n", f);
	}
	for (i = LIST_BLOCK; i < LISTS; i++)
		fprintf(f, "\tapp %s { file(%s.list) }\n", list_words[i],
			list_words[i]);
	fputs("}\n\ndns {\n\tdport(53) -> hijack\n}\n\n", f);
	put_routes(f, common);
	if (fclose(f))
		die("out of memory");
	return text;
}

/* Find the value of an option in a block, or in the section itself if block is
 * NULL. Returns NULL if there is none. The text must be valid.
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
	if (lex.tok == T_END)
		return NULL;
	lex_next();
	lex_next();
	return lex.from;
}

/* Find the start of a block in a section, or the end of the section if there is
 * no such block. end: set to the end of the block.
 */
static const char *find_block(const char *text, const char *section,
			      const char *block, const char **end)
{
	const char *from = NULL;
	bool in_section = false;
	int depth = 0;

	for (lex_start(CONF_PATH, text); lex.tok != T_END; lex_next()) {
		depth += (lex.tok == T_OPEN) - (lex.tok == T_CLOSE);
		if (lex.tok == T_CLOSE && in_section && !depth)
			return lex.from;
		if (lex.tok == T_CLOSE && from && depth == 1) {
			*end = lex.from + 1 + strcspn(lex.from, "\n");
			return from;
		}
		if (lex.tok != T_WORD)
			continue;
		if (!depth)
			in_section = lex_is(section);
		else if (in_section && depth == 1 && lex_is(block))
			from = lex.from;
	}
	die(CONF_PATH ": no %s", section);
}

static char *put(char *text, const char *section, const char *block,
		 const char *name, const char *value)
{
	const char *at = find(text, section, block, name);
	char *with;

	if (!at)
		die(CONF_PATH ": no %s", name);
	if (asprintf(&with, "%.*s%s%s", (int)(at - text), text, value,
		     at + strlen(lex.word)) < 0)
		die("out of memory");
	free(text);
	return with;
}

/* Remove an outbound from the text. from: its position, or the end of the last
 * outbound if it does not exist.
 */
static void without_block(char *text, const char *block, size_t *from)
{
	const char *end = NULL, *at = find_block(text, "outbound", block, &end);

	/* including the indentation */
	while (at > text && at[-1] != '\n')
		at--;
	*from = at - text;
	if (end)
		memmove(text + *from, end, strlen(end) + 1);
}

/* Replace the outbounds of the resolver with those that this server needs. */
static char *with_resolver(char *text, const struct server *server,
			   const struct conf_out *d)
{
	char *with = NULL;
	size_t size, from;
	FILE *f = open_memstream(&with, &size);

	if (!f)
		die("out of memory");
	without_block(text, OUT_BOOTSTRAP, &from);
	without_block(text, OUT_RESOLVER, &from);
	fwrite(text, 1, from, f);
	if (needs_resolver(server, d))
		put_resolver(f, server, d);
	fputs(text + from, f);
	if (fclose(f))
		die("out of memory");
	free(text);
	return with;
}

char *managed_edit(char *text, const struct conf *c,
		   const struct server *server, bool proxy)
{
	const struct conf_out *d;
	char *host = NULL;
	bool needed;

	if (server) {
		d = &c->outs[conf_find_out(c, OUT_DIRECT)];
		needed = needs_resolver(server, d);
		text = with_resolver(text, server, d);
		if (find(text, "outbound", OUT_PROXY, "server_resolver"))
			text = put(text, "outbound", OUT_PROXY,
				   "server_resolver",
				   needed ? OUT_RESOLVER : OUT_DIRECT);
		else if (asprintf(&host, "%s\n\t\tserver_resolver = %s",
				  server->host,
				  needed ? OUT_RESOLVER : OUT_DIRECT) < 0)
			die("out of memory");
		text = put(text, "outbound", OUT_PROXY, "server",
			   host ?: server->host);
		free(host);
		text = put(text, "outbound", OUT_PROXY, "server_port",
			   server->port);
		text = put(text, "outbound", OUT_PROXY, "key", server->key);
		text = put(text, "outbound", OUT_PROXY, "port", a_port());
	}
	return put(text, "route", NULL, "final",
		   proxy ? OUT_PROXY : OUT_DIRECT);
}

static bool is_set(const char *line, const char *name)
{
	const size_t len = strlen(name);

	line += strspn(line, " \t");
	return !strncmp(line, "ipset ", 6) && !strncmp(line + 6, name, len) &&
	       line[6 + len] == ' ';
}

/* Rewrite the text line by line, keeping lines added by the user. Unused sets
 * are removed, because they are errors. renew: the file was written by an older
 * version.
 */
static char *rewritten(const char *text, bool renew, bool lan)
{
	const bool has_exempt = has(text, EXEMPT_TEXT, NULL),
		   has_set = strstr(text, "ipset lan "),
		   set = lan || has(text, LAN_TEXT, "(@lan)"),
		   set_before = has(text, LAN_BEFORE_TEXT, "(@private)");
	const char *from;
	char *with = NULL, *line = NULL;
	size_t size;
	FILE *f = open_memstream(&with, &size);

	if (!f)
		die("out of memory");
	if (renew)
		fputs(FORMAT "\n" FORMAT_REST "\n", f);
	while (each_line(&text, &from, &line)) {
		if (is_line(line, LAN_TEXT) || is_line(line, LAN_BEFORE_TEXT) ||
		    (is_set(line, "lan") && !set) ||
		    (is_set(line, "private") && !set_before))
			continue;
		if (renew && (is_line(line, SYSTEM_TEXT) ||
			      is_line(line, FORMAT_BEFORE) ||
			      is_line(line, FORMAT_REST)))
			continue;
		fwrite(from, 1, text - from, f);
		if (is_line(line, "set {") && set && !has_set)
			fputs("\t" LAN_SET "\n", f);
		if (is_line(line, DNS_BEFORE_TEXT) && !has_exempt)
			fputs("\t" EXEMPT_TEXT "\n", f);
		if (is_line(line, EXEMPT_TEXT) && lan)
			fputs("\t" LAN_TEXT "\n", f);
	}
	if (fclose(f))
		die("out of memory");
	return with;
}

char *managed_renewed(const char *text)
{
	char *former = has(text, FORMAT, NULL) ? NULL :
						 rewritten(text, true, false);
	const char *rest = former ?: text, *from;
	char *with = NULL, *line = NULL;
	size_t size;
	FILE *f = open_memstream(&with, &size);

	if (!f)
		die("out of memory");
	while (each_line(&rest, &from, &line)) {
		if (is_line(line, DNS_BEFORE_TEXT))
			fputs("\t" DNS_REJECT_TEXT "\n", f);
		else
			fwrite(from, 1, rest - from, f);
	}
	if (fclose(f))
		die("out of memory");
	free(former);
	return with;
}

char *managed_with_lan(char *text, bool lan)
{
	char *with = rewritten(text, false, lan);

	free(text);
	return with;
}

char *managed_with_proxy_dns(char *text, const char *address)
{
	const char *at = find(text, "outbound", OUT_PROXY, "dns"), *end;
	char *with;

	if (!at)
		die(CONF_PATH ": no dns");
	/* replace the whole list */
	do {
		if (lex.tok == T_COMMA)
			lex_next();
		end = lex.from + strlen(lex.word);
		lex_next();
	} while (lex.tok == T_COMMA);
	if (asprintf(&with, "%.*s%s%s", (int)(at - text), text, address, end) <
	    0)
		die("out of memory");
	free(text);
	return with;
}

struct importing {
	managed_app_fn *each;
	void *ctx;
	int list;
	bool before; /* written by a version that had was_needed */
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

/* Device-encrypted data of each user, which is readable before the first
 * unlock, see Environment.getDataUserDeDirectory().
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

bool managed_apps_in(int list, managed_app_fn *each, void *ctx)
{
	struct importing to = { .each = each, .ctx = ctx, .list = list };
	const struct app_set set = { .file = (char *)managed_list(list) };

	return apps_in(&set, import, &to);
}

void managed_import(const struct conf *was, managed_app_fn *each, void *ctx)
{
	struct importing to = { .each = each, .ctx = ctx };
	const struct rule *r;
	size_t i;
	int list;

	managed_apps_in(LIST_NO_NETWORK, each, ctx);
	for (list = LIST_BLOCK; !was && list < LISTS; list++)
		managed_apps_in(list, each, ctx);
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
