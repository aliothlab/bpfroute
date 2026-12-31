// SPDX-License-Identifier: GPL-2.0-or-later
/* See managed.h. */
#define pr_fmt(...) "config: " __VA_ARGS__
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

const char *const list_words[LISTS] = { "no-network", "lan-only", "direct",
					"proxy", "lan" };
/* targets of their rules, and of final if the list is the default */
static const char *const targets[LIST_LAN] = { "reject", "lan-only", OUT_DIRECT,
					       OUT_PROXY };

/* In automatic mode, the system tries encrypted DNS first, see configuration.md.
 * With a host name in Private DNS, its queries are routed like other system
 * traffic.
 */
#define DNS_REJECT_TEXT "private-dns(automatic) && dport(853, 443) -> reject"
#define EXEMPT_TEXT "system(essential) -> " OUT_DIRECT
/* If the default outbound is not the proxy, it only applies to apps with their
 * own setting.
 */
#define LAN_TEXT "app(@lan) && daddr(@lan) -> " OUT_DIRECT
#define LAN_PROXY_TEXT "app(@lan) && app(@proxy) && daddr(@lan) -> " OUT_DIRECT

#define NO_NETWORK_TEXT "app(@no-network) -> reject"
#define LAN_ONLY_TEXT "app(@lan-only) -> lan-only"
#define DIRECT_TEXT "app(@direct) -> " OUT_DIRECT
#define PROXY_TEXT "app(@proxy) -> " OUT_PROXY

/* rules in the required order, followed by final */
static const char *const shape[] = { NO_NETWORK_TEXT, LAN_ONLY_TEXT,
				     DNS_REJECT_TEXT, EXEMPT_TEXT,
				     LAN_TEXT,	      DIRECT_TEXT,
				     PROXY_TEXT,      NULL };

static const struct {
	const char *text;
	int kind;
} kinds[] = {
	{ DNS_REJECT_TEXT, RULE_DNS },
	{ EXEMPT_TEXT, RULE_EXEMPT },
	{ LAN_TEXT, RULE_LAN },
	{ LAN_PROXY_TEXT, RULE_LAN },
};

const char *managed_list(int list)
{
	static char path[sizeof(CONF_DIR) + 32];

	snprintf(path, sizeof(path), CONF_DIR "/%s.list", list_words[list]);
	return path;
}

/* First lines of the file. Version 0.1.0 wrote format 2. */
#define FORMAT_OF(n)  \
	"# Format " n \
	", by the app of the phone. It can be changed by hand: it needs"
#define FORMAT FORMAT_OF("3")
#define FORMAT_BEFORE FORMAT_OF("2")
/* its rule for apps without network, and the optional one for the LAN */
#define BLOCK_TEXT "app(@block) -> reject"
#define BLOCK_SET "app block { file(block.list) }"
#define LAN_BEFORE_TEXT "daddr(@lan) -> " OUT_DIRECT
#define FORMAT_REST \
	"# the rules that are here, in this order, and others may stand between them."

/* Defaults for a new file. */
#define UPLINKS "wlan*, rmnet_data*, v4-*, eth*"
/* Addresses that are only valid in the local network (RFC 1918, 4193, 3927 and
 * 4291), and multicast and broadcast. They cannot be reached through a proxy.
 */
#define LAN                                                                \
	"10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 169.254.0.0/16 " \
	"fe80::/10 224.0.0.0/4 255.255.255.255 ff00::/8"
#define LAN_SET "ipset lan { " LAN " }"
/* app sets as written by managed_new() */
#define NO_NETWORK_SET "app no-network { file(no-network.list) }"
#define PROXY_SET "app proxy { file(proxy.list) }"
#define LAN_APPS "app lan { file(lan.list) }"
#define CACHE 4096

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
	for (i = 0; i < c->napp_sets; i++)
		if (c->app_sets[i].bits & match &&
		    (*set < 0 ||
		     !strcmp(c->app_sets[i].name, list_words[LIST_LAN])))
			*set = i;
	if (*set >= 0 && !(match & (match - 1)))
		return RULE_APP;
	for (i = 0; i < ARRAY_SIZE(kinds); i++)
		if (same(c->route_text[route], kinds[i].text))
			return kinds[i].kind;
	*set = -1;
	return RULE_CONF;
}

static bool is_lan_rule(const char *text)
{
	return same(text, LAN_TEXT) || same(text, LAN_PROXY_TEXT);
}

int managed_default(const struct conf *c)
{
	const __u8 last = c->routes[c->nroutes - 1].out;

	return last == OUT_REJECT	 ? LIST_NO_NETWORK :
	       last == OUT_LAN_ONLY	 ? LIST_LAN_ONLY :
	       c->outs[last].shadowsocks ? LIST_PROXY :
					   LIST_DIRECT;
}

bool managed(const struct conf *c)
{
	const int proxy = conf_find_out(c, OUT_PROXY),
		  direct = conf_find_out(c, OUT_DIRECT);
	const __u8 last = c->routes[c->nroutes - 1].out;
	const char *const *text = shape;
	int i;

	for (i = 0; i < c->nroutes && *text; i++)
		text += is_lan_rule(*text) ? is_lan_rule(c->route_text[i]) :
					     same(c->route_text[i], *text);
	return !*text && proxy >= 0 && c->outs[proxy].shadowsocks &&
	       direct >= 0 && !c->outs[direct].port &&
	       (last == proxy || last == direct || last == OUT_REJECT ||
		last == OUT_LAN_ONLY);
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
		if (kind == RULE_CONF && !only_apps(c, c->routes[i].match))
			return false;
	}
	return true;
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

/* rule for the LAN with this default */
static const char *lan_rule(int list)
{
	return list == LIST_PROXY ? LAN_TEXT : LAN_PROXY_TEXT;
}

static void put_routes(FILE *f, const struct common *common)
{
	size_t i;

	fputs("route {\n", f);
	for (i = 0; shape[i]; i++)
		fprintf(f, "\t%s\n",
			is_lan_rule(shape[i]) ? lan_rule(common->list) :
						shape[i]);
	fprintf(f, "\tfinal -> %s\n}\n", targets[common->list]);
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
	fputs("}\n\nset {\n\t" LAN_SET "\n", f);
	for (i = 0; i < LISTS; i++)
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

/* Replace the rule for the LAN with that for this default. */
static char *with_lan_rule(char *text, int list)
{
	const char *rest = text, *from;
	char *with = NULL, *line = NULL;
	size_t size;
	FILE *f = open_memstream(&with, &size);

	if (!f)
		die("out of memory");
	while (each_line(&rest, &from, &line))
		if (is_lan_rule(line + strspn(line, " \t")))
			fprintf(f, "\t%s\n", lan_rule(list));
		else
			fwrite(from, 1, rest - from, f);
	if (fclose(f))
		die("out of memory");
	free(text);
	return with;
}

char *managed_edit(char *text, const struct conf *c,
		   const struct server *server, int list)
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
	return put(with_lan_rule(text, list), "route", NULL, "final",
		   targets[list]);
}

/* Whether the text contains the set of LAN_SET, possibly with other addresses. */
static bool has_lan_set(const char *text)
{
	static const char start[] = "ipset lan ";
	const char *from;
	char *line = NULL;
	bool found = false;

	while (each_line(&text, &from, &line))
		found |= !strncmp(line + strspn(line, " \t"), start,
				  strlen(start));
	return found;
}

char *managed_renewed(char *text)
{
	const bool has_set = has_lan_set(text);
	const char *rest = text, *from;
	char *with = NULL, *line = NULL;
	size_t size;
	FILE *f;

	if (strncmp(text, FORMAT_BEFORE "\n", strlen(FORMAT_BEFORE "\n"))) {
		free(text);
		return NULL;
	}
	f = open_memstream(&with, &size);
	if (!f)
		die("out of memory");
	while (each_line(&rest, &from, &line)) {
		if (is_line(line, LAN_BEFORE_TEXT))
			continue;
		if (is_line(line, FORMAT_BEFORE))
			fputs(FORMAT "\n", f);
		else if (is_line(line, BLOCK_SET))
			fputs("\t" NO_NETWORK_SET "\n", f);
		else if (is_line(line, BLOCK_TEXT))
			fputs("\t" NO_NETWORK_TEXT "\n", f);
		else
			fwrite(from, 1, rest - from, f);
		if (is_line(line, "set {") && !has_set)
			fputs("\t" LAN_SET "\n", f);
		else if (is_line(line, PROXY_SET))
			fputs("\t" LAN_APPS "\n", f);
		else if (is_line(line, EXEMPT_TEXT))
			fputs("\t" LAN_TEXT "\n", f);
	}
	if (fclose(f))
		die("out of memory");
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
	const char *name;
};

static void import_for(void *ctx, int user)
{
	const struct importing *to = ctx;
	char path[400];

	snprintf(path, sizeof(path), USERS "/%d/%s", user, to->name);
	if (!user || !access(path, F_OK))
		to->each(to->ctx, to->list, to->name, user);
}

static void import(void *ctx, const struct app_bits *app)
{
	struct importing *to = ctx;

	to->name = app->name;
	if (app->user < 0)
		apps_users(import_for, to);
	else
		to->each(to->ctx, to->list, app->name, app->user);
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

	managed_apps_in(LIST_LAN, each, ctx);
	for (list = 0; !was && list < LIST_LAN; list++)
		managed_apps_in(list, each, ctx);
	if (!was)
		return;
	for (r = was->routes; r < was->routes + was->nroutes; r++) {
		if (!only_apps(was, r->match))
			continue;
		to.list = r->out == OUT_REJECT	 ? LIST_NO_NETWORK :
			  r->out == OUT_LAN_ONLY ? LIST_LAN_ONLY :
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
