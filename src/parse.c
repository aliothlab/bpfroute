// SPDX-License-Identifier: GPL-2.0-or-later
/* Parser of the configuration file. Errors are reported with the line number.
 * Nothing in the kernel is modified.
 *
 * To add a key, add an entry to the table of its block and a function that
 * reads it.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "config: " __VA_ARGS__
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <linux/rtnetlink.h>
#include "address.h"
#include "conf.h"
#include "hosts.h"
#include "lex.h"
#include "parse.h"
#include "platform.h"
#include "rule.h"
#include "value.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/strscpy.h"

/* priority of the kernel's rule for the main table */
#define RULE_MAIN 32766

static struct conf *into;
/* line numbers for errors that are detected at the end */
static int cache_line, numbers_line, out_lines[OUT_MAX];

/* keys used in more than one block */

static void read_mark(void *to)
{
	__u32 *mark = to;

	*mark = lex_number_value();
	if (!*mark)
		lex_fail("mark must not be 0");
}

static void read_table(void *to)
{
	__u32 *table = to;

	*table = lex_number_value();
	if (!*table || (*table >= RT_TABLE_DEFAULT && *table <= RT_TABLE_LOCAL))
		lex_fail("table %u is reserved by the kernel", *table);
}

static void read_port(void *to)
{
	lex_one_value();
	if (!parse_port(lex.word, to))
		lex_fail("%s: not a port", lex.word);
	lex_next();
	lex_end_line();
}

static void read_net_port(void *to)
{
	__u16 port;

	read_port(&port);
	*(__be16 *)to = htons(port);
}

static bool base64(char c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
	       (c >= '0' && c <= '9') || c == '+' || c == '/';
}

bool conf_good_key(const char *text)
{
	int i;

	/* the last character only encodes 4 bits */
	for (i = 0; i < KEY_TEXT - 1; i++)
		if (!base64(text[i]))
			return false;
	return !strcmp(text + i, "=") &&
	       strchr("AEIMQUYcgkosw048", text[i - 1]);
}

bool conf_read_key(const char *file, char key[KEY_TEXT + 1], const char **why)
{
	int fd = open(file, O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
	struct stat st;
	char end;
	bool ok;

	*why = NULL;
	if (fd < 0 || fstat(fd, &st))
		*why = strerror(errno);
	else if (!S_ISREG(st.st_mode))
		*why = "not a file";
	else if ((st.st_uid && st.st_uid != geteuid() &&
		  !platform_owns_key(st.st_uid)) ||
		 st.st_mode & 077)
		*why = "readable or writable by others, run chown root and chmod 600";
	ok = !*why && read(fd, key, KEY_TEXT) == KEY_TEXT &&
	     (!read(fd, &end, 1) || (end == '\n' && !read(fd, &end, 1)));
	if (fd >= 0)
		close(fd);
	key[KEY_TEXT] = '\0';
	if (*why || (ok && conf_good_key(key)))
		return !*why;
	*why = "not a key, create one with: openssl rand -base64 32";
	return false;
}

static void read_key(void *to)
{
	char key[KEY_TEXT + 1], *file;
	const char *why;

	lex_one_value();
	if (asprintf(&file, "%s%s", lex.word[0] == '/' ? "" : CONF_DIR "/",
		     lex.word) < 0)
		lex_fail("out of memory");
	if (!conf_read_key(file, key, &why)) {
		if (!platform_key_comes(file))
			lex_fail("%s: %s", file, why);
		into->key_missing = true;
	}
	explicit_bzero(key, sizeof(key));
	lex_next();
	lex_end_line();
	*(char **)to = file;
}

static bool is_loopback(const struct ip *ip)
{
	if (is_v4(ip))
		return ntohl(ip->a[3]) >> 24 == 127;
	return !ip->a[0] && !ip->a[1] && !ip->a[2] && ip->a[3] == htonl(1);
}

static struct ip address_value(void)
{
	struct ip ip;

	if (lex.tok != T_WORD)
		lex_fail("expected an address");
	if (!ip_parse(lex.word, &ip))
		lex_fail("%s: not an address", lex.word);
	lex_next();
	return ip;
}

/* global */

static const struct key mark_keys[] = {
	KEY("tproxy", read_mark, struct conf, mark_tproxy),
	KEY("direct", read_mark, struct conf, mark_direct),
	KEY("hijack", read_mark, struct conf, mark_hijack),
};

static void read_marks(void *to)
{
	const __u32 *a = &into->mark_tproxy, *b = &into->mark_direct,
		    *c = &into->mark_hijack;

	lex_next();
	lex_open_block();
	lex_read_keys("mark", mark_keys, ARRAY_SIZE(mark_keys), to);
	if ((*a && (*a == *b || *a == *c)) || (*b && *b == *c))
		lex_fail("the marks must differ");
	lex_close_block();
}

static void read_priority(void *to)
{
	__u32 *priority = to;

	*priority = lex_number_value();
	if (!*priority || *priority >= RULE_MAIN)
		lex_fail("priority %u: must be between 1 and %d", *priority,
			 RULE_MAIN - 1);
}

static const struct key number_keys[] = {
	KEY("priority", read_priority, struct conf, rule_priority),
	KEY("table", read_table, struct conf, rule_table),
};

static void read_rule_numbers(void *to)
{
	unsigned int seen;

	numbers_line = lex.line;
	lex_next();
	lex_open_block();
	seen = lex_read_keys("rule", number_keys, ARRAY_SIZE(number_keys), to);
	if (!lex_has_key(seen, number_keys, "priority"))
		lex_fail("missing priority in rule");
	lex_close_block();
}

/* The page has no authentication, so only loopback addresses are allowed. */
static void read_monitor_address(void *to)
{
	struct ip *ip = to;
	char text[WORD_MAX];

	lex_one_value();
	strscpy(text, lex.word, sizeof(text));
	*ip = address_value();
	if (!is_loopback(ip))
		lex_fail("%s: the monitor address must be a loopback address",
			 text);
	lex_end_line();
}

static void read_geoip(void *to)
{
	const size_t size = sizeof(into->geoip);

	lex_one_value();
	if ((size_t)snprintf(to, size, "%s%s",
			     lex.word[0] == '/' ? "" : DATA_DIR "/",
			     lex.word) >= size)
		lex_fail("%s: path is longer than %zu bytes", lex.word,
			 size - 1);
	lex_next();
	lex_end_line();
}

static const struct key monitor_keys[] = {
	KEY("address", read_monitor_address, struct conf, monitor.ip),
	KEY("port", read_net_port, struct conf, monitor.port),
	KEY("geoip", read_geoip, struct conf, geoip),
	OLD_KEY("listen", "address and port"),
};

static void read_monitor(void *to)
{
	unsigned int seen;

	lex_next();
	lex_open_block();
	seen = lex_read_keys("monitor", monitor_keys, ARRAY_SIZE(monitor_keys),
			     to);
	if (!lex_has_key(seen, monitor_keys, "address") ||
	    !lex_has_key(seen, monitor_keys, "port"))
		lex_fail("missing address or port in monitor");
	into->monitor_uid = user_id(MONITOR_USER);
	lex_close_block();
}

static void check_lan(const char *s)
{
	size_t i;

	check_ifname(s, true);
	if (conf_ifname_matches(s, "lo"))
		lex_fail("%s: lo cannot be specified in lan", s);
	for (i = 0; i < into->nlans; i++) {
		if (!strcmp(into->lans[i], s))
			lex_fail("duplicate %s", s);
		if (conf_ifname_matches(into->lans[i], s) ||
		    conf_ifname_matches(s, into->lans[i]))
			lex_fail("%s and %s in lan overlap", into->lans[i], s);
	}
}

/* Interfaces that provide network access. */
static void read_uplink(void *to)
{
	size_t i;

	(void)to;
	lex_one_value();
	for (;;) {
		if (lex.tok != T_WORD)
			lex_fail("expected an interface name");
		check_ifname(lex.word, true);
		if (conf_ifname_matches(lex.word, "lo"))
			lex_fail("%s: lo cannot be specified in uplink",
				 lex.word);
		for (i = 0; i < into->nuplinks; i++)
			if (!strcmp(into->uplinks[i], lex.word))
				lex_fail("duplicate %s", lex.word);
		if (into->nuplinks == LAN_MAX)
			lex_fail("more than %d interfaces in uplink", LAN_MAX);
		strscpy(*array_push(into->uplinks, into->nuplinks), lex.word,
			sizeof(*into->uplinks));
		lex_next();
		if (lex.tok != T_COMMA)
			break;
		lex_next();
	}
	lex_end_line();
}

/* Interfaces of LAN devices that use this host as their gateway. */
static void read_lan(void *to)
{
	(void)to;
	lex_one_value();
	for (;;) {
		if (lex.tok != T_WORD)
			lex_fail("expected an interface name");
		check_lan(lex.word);
		if (into->nlans == LAN_MAX)
			lex_fail("more than %d interfaces in lan", LAN_MAX);
		strscpy(*array_push(into->lans, into->nlans), lex.word,
			IF_NAMESIZE);
		lex_next();
		if (lex.tok != T_COMMA)
			break;
		lex_next();
	}
	lex_end_line();
}

static void read_log_level(void *to)
{
	int i;

	lex_one_value();
	for (i = 0; log_levels[i] && !lex_is(log_levels[i]); i++)
		;
	if (!log_levels[i])
		lex_fail(
			"unknown level '%s', expected err, warning, notice, info, debug",
			lex.word);
	*(int *)to = LOG_ERR + i;
	lex_next();
	lex_end_line();
}

static void read_dns_cache(void *to)
{
	__u32 *answers = to;

	cache_line = lex.line;
	*answers = lex_number_value();
	if (!*answers || *answers > 65536) {
		lex_at(lex.path, cache_line);
		lex_fail("dns-cache %u: must be between 1 and 65536", *answers);
	}
}

static void read_not_ready(void *to)
{
	lex_one_value();
	if (!lex_is("reject"))
		lex_fail("not-ready must be reject");
	*(bool *)to = true;
	lex_next();
	lex_end_line();
}

static const struct key global_keys[] = {
	KEY("not-ready", read_not_ready, struct conf, not_ready_reject),
	KEY("log-level", read_log_level, struct conf, log_level),
	KEY("lan", read_lan, struct conf, lans),
	KEY("uplink", read_uplink, struct conf, uplinks),
	KEY("dns-cache", read_dns_cache, struct conf, dns_cache),
	KEY_TO_ALL("mark", read_marks),
	KEY_TO_ALL("rule", read_rule_numbers),
	KEY_TO_ALL("monitor", read_monitor),
};

static void read_global(void)
{
	lex_read_keys("section global", global_keys, ARRAY_SIZE(global_keys),
		      into);
	if (!into->mark_tproxy != !into->rule_table)
		lex_fail(
			"mark { tproxy } and rule { table } must be specified together");
}

/* Check the name of an inbound or outbound. */
static void check_name(const char *what, size_t size)
{
	if (lex.tok != T_WORD)
		lex_fail("expected the name of an %s", what);
	if (strlen(lex.word) >= size)
		lex_fail("%s: name is longer than %zu characters", lex.word,
			 size - 1);
}

/* inbound */

static bool everywhere(const struct ip *ip)
{
	return !ip->a[0] && !ip->a[1] && !ip->a[3] &&
	       (!ip->a[2] || ip->a[2] == MAPPED);
}

/* Whether a socket listening on a receives packets sent to b. */
static bool covers(const struct ip *a, const struct ip *b)
{
	return everywhere(a) ? is_v4(a) == is_v4(b) : !memcmp(a, b, sizeof(*a));
}

static bool collide(const struct conf_in *a, const struct conf_in *b)
{
	int i, j;

	if (a->port != b->port)
		return false;
	for (i = 0; i < a->naddrs; i++)
		for (j = 0; j < b->naddrs; j++)
			if (covers(&a->addrs[i], &b->addrs[j]) ||
			    covers(&b->addrs[j], &a->addrs[i]))
				return true;
	return !a->naddrs || !b->naddrs;
}

static void read_in_type(void *to)
{
	lex_one_value();
	if (!lex_is("shadowsocks"))
		lex_fail("unknown type '%s', expected shadowsocks", lex.word);
	(void)to;
	lex_next();
	lex_end_line();
}

static void read_listen_addresses(void *to)
{
	struct conf_in *in = to;
	char one[INET6_ADDRSTRLEN], all[INET6_ADDRSTRLEN];
	const struct ip *a;
	struct ip ip;

	lex_one_value();
	for (;;) {
		if (in->naddrs == LISTEN_MAX)
			lex_fail("more than %d addresses", LISTEN_MAX);
		ip = address_value();
		for (a = in->addrs; a < in->addrs + in->naddrs; a++) {
			bool by = covers(a, &ip);

			if (by || covers(&ip, a))
				lex_fail(
					"inbound %s: %s is already covered by %s",
					in->name.s, ip_text(one, by ? &ip : a),
					ip_text(all, by ? a : &ip));
		}
		in->addrs[in->naddrs++] = ip;
		if (lex.tok != T_COMMA)
			break;
		lex_next();
	}
	lex_end_line();
}

static const struct key in_keys[] = {
	KEY_TO_ALL("type", read_in_type),
	KEY_TO_ALL("address", read_listen_addresses),
	KEY("port", read_port, struct conf_in, port),
	KEY("key", read_key, struct conf_in, key),
	OLD_KEY("listen", "address and port"),
};

static void read_inbound(struct conf_in *in)
{
	const struct conf_in *other;
	unsigned int seen;

	lex_open_block();
	seen = lex_read_keys("inbound", in_keys, ARRAY_SIZE(in_keys), in);
	if (!lex_has_key(seen, in_keys, "type"))
		lex_fail("inbound %s: missing type", in->name.s);
	if (!in->port)
		lex_fail("inbound %s: missing port", in->name.s);
	if (!in->key)
		lex_fail("inbound %s: missing key", in->name.s);
	for (other = into->ins; other < in; other++)
		if (collide(other, in))
			lex_fail(
				"inbound %s: address and port already used by inbound %s",
				in->name.s, other->name.s);
	lex_close_block();
}

static void read_inbounds(void)
{
	struct conf_in *in;

	while (!lex_closed()) {
		check_name("inbound", INBOUND_NAME);
		if (conf_find_in(into, lex.word))
			lex_fail("duplicate inbound %s", lex.word);
		in = array_push(into->ins, into->nins);
		memset(in, 0, sizeof(*in));
		strscpy(in->name.s, lex.word, sizeof(in->name.s));
		lex_next();
		read_inbound(in);
	}
	if (into->nins)
		into->server_uid = user_id(SERVER_USER);
}

/* outbound */

static void read_type(void *to)
{
	struct conf_out *o = to;

	lex_one_value();
	o->tproxy = lex_is("tproxy") && lex_exists("type", "tproxy");
	o->shadowsocks = lex_is("shadowsocks");
	if (!lex_is("direct") && !o->tproxy && !o->shadowsocks)
		lex_fail("unknown type '%s', expected direct, %sshadowsocks",
			 lex.word,
			 lex_exists("type", "tproxy") ? "tproxy, " : "");
	lex_next();
	lex_end_line();
}

static void read_out_port(void *to)
{
	struct conf_out *o = to, *other;

	lex_one_value();
	if (!parse_port(lex.word, &o->port))
		lex_fail("%s: not a port", lex.word);
	for (other = into->outs; other < o; other++)
		if (other->port == o->port)
			lex_fail("port %u is already used by outbound %s",
				 o->port, other->name);
	lex_next();
	lex_end_line();
}

static void read_resolvers(void *to)
{
	struct conf_out *o = to;
	bool none = false;

	lex_one_value();
	for (;;) {
		if (lex.tok != T_WORD)
			lex_fail("expected a resolver address");
		if (!strcmp(lex.word, "none")) {
			none = true;
		} else if (!strcmp(lex.word, "original") &&
			   lex_exists("dns", "original")) {
			o->original = true;
		} else if (platform_resolver(lex.word)) {
			if (o->url)
				lex_fail("%s and %s: only one can be specified",
					 o->url, lex.word);
			o->url = lex_strdup(lex.word);
		} else {
			if (o->ndns == DNS_MAX)
				lex_fail("more than %d resolvers", DNS_MAX);
			if (!parse_endpoint(lex.word, &o->dns[o->ndns++]))
				lex_fail("%s: not an address", lex.word);
		}
		lex_next();
		if (lex.tok != T_COMMA)
			break;
		lex_next();
	}
	if (none + o->original + !!o->url + !!o->ndns > 1)
		lex_fail("%s cannot be specified with other values",
			 none	     ? "none" :
			 o->original ? "original" :
				       o->url);
	lex_end_line();
}

static void read_owner(void *to)
{
	struct conf_out *o = to;

	lex_one_value();
	o->owner = user_id(lex.word);
	o->owned = true;
	lex_next();
	lex_end_line();
}

/* A name whose last label is numeric is an invalid address, RFC 3696 section 2.
 */
static bool ends_in_number(const char *name)
{
	const char *dot = strrchr(name, '.'), *last = dot ? dot + 1 : name;

	return !last[strspn(last, "0123456789")];
}

static void read_server(void *to)
{
	struct conf_out *o = to;
	char name[WORD_MAX];

	lex_one_value();
	if (!ip_parse(lex.word, &o->server.ip)) {
		if (!parse_domain(lex.word, name) || ends_in_number(name))
			lex_fail("%s: neither an address nor a name", lex.word);
		o->host = lex_strdup(name);
		hosts_find(HOSTS_PATH, name, &o->server.ip);
	}
	lex_next();
	lex_end_line();
}

static void read_resolver(void *to)
{
	lex_one_value();
	check_name("outbound", OUT_NAME);
	strscpy(to, lex.word, OUT_NAME);
	lex_next();
	lex_end_line();
}

static void read_oifname(void *to)
{
	lex_one_value();
	check_ifname(lex.word, false);
	if (!strcmp(lex.word, "lo") || conf_in_lan(into, lex.word))
		lex_fail("%s cannot be specified in oifname%s", lex.word,
			 strcmp(lex.word, "lo") ? ", it is in lan" : "");
	strscpy(to, lex.word, IF_NAMESIZE);
	lex_next();
	lex_end_line();
}

static const struct key out_keys[] = {
	KEY_TO_ALL("type", read_type),
	KEY_TO_ALL("port", read_out_port),
	KEY_TO_ALL("dns", read_resolvers),
	KEY_TO_ALL("owner", read_owner),
	KEY_TO_ALL("server", read_server),
	KEY("server_port", read_net_port, struct conf_out, server.port),
	KEY("server_resolver", read_resolver, struct conf_out, resolver),
	KEY("key", read_key, struct conf_out, key),
	KEY("oifname", read_oifname, struct conf_out, oifname),
	KEY("mark", read_mark, struct conf_out, mark),
	KEY("table", read_table, struct conf_out, table),
};

/* An outbound with an interface needs its own mark and table. */
static void check_oifname(const struct conf_out *o)
{
	const struct conf_out *other;
	int i;

	if (!o->oifname[0] && !o->mark && !o->table)
		return;
	if (o->tproxy || o->shadowsocks)
		lex_fail(
			"outbound %s: type %s does not support oifname, mark or table",
			o->name, o->tproxy ? "tproxy" : "shadowsocks");
	if (!o->oifname[0] || !o->mark || !o->table)
		lex_fail(
			"outbound %s: oifname, mark and table must be specified together",
			o->name);
	/* the next priority is used as well */
	if (!into->rule_priority)
		lex_fail(
			"outbound %s: oifname requires rule { priority } in global",
			o->name);
	if (into->rule_priority >= RULE_MAIN - 1)
		lex_fail(
			"outbound %s: oifname requires a priority below %d, not %u",
			o->name, RULE_MAIN - 1, into->rule_priority);
	if (o->mark == into->mark_tproxy || o->mark == into->mark_direct ||
	    o->mark == into->mark_hijack)
		lex_fail("outbound %s: mark %u is already used in global",
			 o->name, o->mark);
	if (o->table == into->rule_table)
		lex_fail(
			"outbound %s: table %u is already used by rule in global",
			o->name, o->table);
	for (other = into->outs; other < o; other++)
		if (other->mark == o->mark || other->table == o->table)
			lex_fail(
				"outbound %s: %s %u is already used by outbound %s",
				o->name,
				other->mark == o->mark ? "mark" : "table",
				other->mark == o->mark ? o->mark : o->table,
				other->name);
	for (i = 0; i < o->ndns; i++)
		if (is_loopback(&o->dns[i].ip))
			lex_fail(
				"outbound %s: a resolver on this host does not send its queries through %s",
				o->name, o->oifname);
}

/* The name in the URL is only resolved through the configured server_resolver.
 */
static void check_url(const struct conf_out *o)
{
	const bool named = !ip_parse(platform_resolver(o->url), &(struct ip){});

	if (o->tproxy || o->shadowsocks)
		lex_fail("outbound %s: dns = %s takes one of type direct",
			 o->name, o->url);
	if (named && !o->resolver[0])
		lex_fail("outbound %s: dns = %s needs a server_resolver",
			 o->name, o->url);
	if (!named && o->resolver[0])
		lex_fail("outbound %s: dns = %s takes no server_resolver",
			 o->name, o->url);
}

/* Check which keys are allowed for each type. */
static void check_keys(const struct conf_out *o, unsigned int seen)
{
	const char *type = o->tproxy	  ? "tproxy" :
			   o->shadowsocks ? "shadowsocks" :
					    "direct";
	const bool proxy = o->tproxy || o->shadowsocks,
		   server = lex_has_key(seen, out_keys, "server"),
		   port = lex_has_key(seen, out_keys, "server_port");

	if (!lex_has_key(seen, out_keys, "type"))
		lex_fail("outbound %s: missing type", o->name);
	if (!lex_has_key(seen, out_keys, "dns"))
		lex_fail("outbound %s: missing dns", o->name);
	if (proxy && !o->port)
		lex_fail("outbound %s: type %s requires port", o->name, type);
	if (!proxy && o->port)
		lex_fail("outbound %s: type %s does not support port", o->name,
			 type);
	if (!o->tproxy && o->owned)
		lex_fail("outbound %s: type %s does not support owner", o->name,
			 type);
	if (o->shadowsocks && (!server || !port || !o->key))
		lex_fail(
			"outbound %s: type %s requires server, server_port and key",
			o->name, type);
	if (o->url)
		check_url(o);
	else if (!o->shadowsocks &&
		 (server || port || o->key || o->resolver[0]))
		lex_fail(
			"outbound %s: type %s does not support server, server_port, server_resolver or key",
			o->name, type);
	if (proxy && !into->mark_tproxy)
		lex_fail(
			"outbound %s: type %s requires mark { tproxy } in global",
			o->name, type);
	if (proxy && !into->rule_table)
		lex_fail(
			"outbound %s: type %s requires rule { priority, table } in global",
			o->name, type);
	check_oifname(o);
}

static void read_outbound(struct conf_out *o)
{
	lex_open_block();
	check_keys(o, lex_read_keys("outbound", out_keys, ARRAY_SIZE(out_keys),
				    o));
	if (o->original && o->port)
		lex_fail("outbound %s: dns = original takes one of type direct",
			 o->name);
	if (o->shadowsocks) {
		o->owned = true;
		into->client_uid = user_id(CLIENT_USER);
		o->owner = into->client_uid;
	}
	lex_close_block();
}

/* The resolver must be of type direct, because the address of a proxy server
 * cannot be resolved through the proxy.
 */
static void find_resolver(struct conf_out *o)
{
	struct conf_out *r;
	int i;

	if (!o->resolver[0]) {
		if (o->host &&
		    !memcmp(&o->server.ip, &(struct ip){}, sizeof(struct ip)))
			lex_fail("outbound %s: %s is not in " HOSTS_PATH
				 " and server_resolver is not set",
				 o->name, o->host);
		return;
	}
	i = conf_find_out(into, o->resolver);
	if (i < 0)
		lex_fail("outbound %s: server_resolver: unknown outbound '%s'",
			 o->name, o->resolver);
	r = &into->outs[i];
	if (r->port)
		lex_fail(
			"outbound %s: server_resolver: outbound %s is not of type direct",
			o->name, r->name);
	if (o->url && r->url)
		lex_fail(
			"outbound %s: server_resolver: outbound %s has a dns to resolve itself",
			o->name, r->name);
	if (!r->ndns && !r->original && !r->url)
		lex_fail(
			"outbound %s: server_resolver: outbound %s has dns = none",
			o->name, r->name);
	r->used = true;
	if (o->host && r->ndns)
		into->resolves = true;
}

static void read_outbounds(void)
{
	static const char *const reserved[] = { "reject", "hijack", "pass",
						"final" };
	struct conf_out *o;
	unsigned int i;
	int line;

	while (!lex_closed()) {
		check_name("outbound", OUT_NAME);
		for (i = 0; i < ARRAY_SIZE(reserved); i++)
			if (lex_is(reserved[i]))
				lex_fail(
					"%s: reserved, cannot be used as an outbound name",
					lex.word);
		if (conf_find_out(into, lex.word) >= 0)
			lex_fail("duplicate outbound %s", lex.word);
		if (into->nouts == OUT_MAX)
			lex_fail("more than %d outbounds", OUT_MAX);
		o = &into->outs[into->nouts];
		out_lines[into->nouts] = lex.line;
		strscpy(o->name, lex.word, sizeof(o->name));
		lex_next();
		read_outbound(o);
		into->nouts++;
	}
	line = lex.line;
	for (i = 0; i < (unsigned int)into->nouts; i++) {
		lex_at(lex.path, out_lines[i]);
		find_resolver(&into->outs[i]);
	}
	lex_at(lex.path, line);
}

/* whole file */

static void read_dns(void)
{
	read_rules(true);
}

static void read_route(void)
{
	read_rules(false);
}

/* in the order required in the file */
enum { GLOBAL, INBOUND, OUTBOUND, SET, DNS, ROUTE, NSECTIONS };

static const struct {
	const char *name;
	void (*read)(void); /* parses the contents of the block */
} sections[NSECTIONS] = {
	[GLOBAL] = { "global", read_global },
	[INBOUND] = { "inbound", read_inbounds },
	[OUTBOUND] = { "outbound", read_outbounds },
	[SET] = { "set", read_sets },
	[DNS] = { "dns", read_dns },
	[ROUTE] = { "route", read_route },
};

/* index in the table, NSECTIONS if unknown */
static int find_section(void)
{
	int i;

	for (i = 0; i < NSECTIONS; i++)
		if (lex_is(sections[i].name) &&
		    lex_exists("section", sections[i].name))
			break;
	return i;
}

static void __noreturn unknown_section(void)
{
	char names[WORD_MAX] = "";
	size_t len = 0;
	int i;

	for (i = 0; i < NSECTIONS; i++)
		if (lex_exists("section", sections[i].name))
			len += snprintf(names + len, sizeof(names) - len,
					"%s%s", len ? ", " : "",
					sections[i].name);
	lex_fail("unknown section '%s', expected %s", lex.word, names);
}

/* Find the sections of the file, checking duplicates and order. */
static unsigned int scan_sections(void)
{
	unsigned int seen = 0;
	int section, last = -1, depth = 0;

	for (; lex.tok != T_END; lex_next()) {
		if (lex.tok == T_OPEN) {
			depth++;
		} else if (lex.tok == T_CLOSE) {
			if (!depth--)
				lex_fail("} without {");
		} else if (lex.tok == T_WORD && !depth) {
			section = find_section();
			if (section == NSECTIONS)
				unknown_section();
			if (seen & 1u << section)
				lex_fail("duplicate section %s", lex.word);
			if (section < last)
				lex_fail("section %s must come before %s",
					 lex.word, sections[last].name);
			seen |= 1u << section;
			last = section;
		}
	}
	return seen;
}

/* Split a line into at most n words, with braces and equals signs as separate
 * words, and remove the comment. room must be three times the size of text.
 */
static int split_line(char *text, char *room, char **w, int n)
{
	char *s, *d = room, *save;
	int i = 0;

	*strchrnul(text, '#') = '\0';
	for (s = text; *s; s++) {
		if (strchr("={}", *s)) {
			*d++ = ' ';
			*d++ = *s;
			*d++ = ' ';
		} else {
			*d++ = *s;
		}
	}
	*d = '\0';
	for (s = strtok_r(room, " \t\r\n", &save); s && i < n;
	     s = strtok_r(NULL, " \t\r\n", &save))
		w[i++] = s;
	return i;
}

/* Read a line. Adds a missing newline at the end of the file. For long lines,
 * the remainder is skipped, as it can only be a comment.
 */
static bool next_line(FILE *f, char *text, size_t size)
{
	int c;

	if (!fgets(text, size, f))
		return false;
	if (!strchr(text, '\n'))
		while ((c = getc(f)) != EOF && c != '\n')
			;
	return true;
}

/* Change in nesting depth caused by a line. */
static int blocks_opened(const char *text)
{
	int n = 0;

	for (; *text; text++)
		n += (*text == '{') - (*text == '}');
	return n;
}

static int find_value(const char *const *values, const char *word)
{
	int i;

	for (i = 0; values[i]; i++)
		if (!strcmp(word, values[i]))
			return i;
	return -1;
}

/* Get the value of a key in global without validating the rest of the file.
 * Used for settings that are needed even if the configuration is invalid.
 * Returns the index of the value, or -1.
 */
static int value_ahead(const char *file, const char *key,
		       const char *const *values)
{
	FILE *f = fopen(file, "r");
	char text[512], room[3 * sizeof(text)], *w[4];
	int depth = 0, found = -1, n;

	if (!f)
		return -1;
	while (found < 0 && next_line(f, text, sizeof(text))) {
		n = split_line(text, room, w, ARRAY_SIZE(w));
		if (!depth) {
			depth = n == 2 && !strcmp(w[0], "global") &&
				!strcmp(w[1], "{");
			continue;
		}
		if (depth == 1 && n == 3 && !strcmp(w[0], key) &&
		    !strcmp(w[1], "="))
			found = find_value(values, w[2]);
		depth += blocks_opened(text);
		if (depth <= 0)
			break;
	}
	fclose(f);
	return found;
}

bool conf_not_ready_reject(const char *file)
{
	static const char *const values[] = { "reject", NULL };

	return !value_ahead(file, "not-ready", values);
}

int conf_log_level(const char *file)
{
	int i = value_ahead(file, "log-level", log_levels);

	return i < 0 ? LOG_INFO : LOG_ERR + i;
}

static void finish(unsigned int seen)
{
	bool alone = false;
	int o;

	if (!(seen & 1u << OUTBOUND))
		lex_fail("missing section outbound");
	if (!(seen & 1u << ROUTE))
		lex_fail("missing section route");
	if (into->dns_cache && !into->hijacks) {
		lex_at(lex.path, cache_line);
		lex_fail("dns-cache requires a hijack rule in dns");
	}
	for (o = 0; o < into->nouts; o++) {
		if (!into->outs[o].used) {
			lex_at(lex.path, out_lines[o]);
			lex_fail("outbound %s is not used", into->outs[o].name);
		}
		alone |= into->outs[o].oifname[0];
	}
	if (into->rule_priority && !into->rule_table && !alone) {
		lex_at(lex.path, numbers_line);
		lex_fail("missing table in rule");
	}
	rules_finish();
}

static void log_summary(void)
{
	char resolvers[DNS_MAX * (ENDPOINT_TEXT + 2) + 1], text[ENDPOINT_TEXT];
	char at[LISTEN_MAX * (ENDPOINT_TEXT + 2) + 1];
	const struct conf_in *in;
	const struct conf_out *o;
	size_t n;
	int i;

	for (in = into->ins; in < into->ins + into->nins; in++) {
		if (!in->naddrs)
			snprintf(at, sizeof(at), "port %u", in->port);
		for (i = 0, n = 0; i < in->naddrs; i++) {
			endpoint_text(text, &in->addrs[i], htons(in->port));
			n += snprintf(at + n, sizeof(at) - n, "%s%s",
				      i ? ", " : "", text);
		}
		pr_info("inbound %s: shadowsocks, %s", in->name.s, at);
	}
	for (o = into->outs; o < into->outs + into->nouts; o++) {
		strscpy(resolvers,
			o->url	    ? o->url :
			o->original ? "original" :
				      "none",
			sizeof(resolvers));
		for (i = 0, n = 0; i < o->ndns; i++) {
			endpoint_text(text, &o->dns[i].ip, o->dns[i].port);
			n += snprintf(resolvers + n, sizeof(resolvers) - n,
				      "%s%s", i ? ", " : "", text);
		}
		if (o->port)
			outbound_log(LOG_INFO, o->name,
				     "%s, port %u, resolvers: %s",
				     o->tproxy ? "tproxy" : "shadowsocks",
				     o->port, resolvers);
		else if (o->oifname[0])
			outbound_log(
				LOG_INFO, o->name,
				"direct, oifname %s, mark %#x, table %u, resolvers: %s",
				o->oifname, o->mark, o->table, resolvers);
		else
			outbound_log(LOG_INFO, o->name, "direct, resolvers: %s",
				     resolvers);
	}
	pr_info("%s: %d outbounds, %d route rules, %d dns rules, %zu prefixes, %zu domains",
		lex.path, into->nouts, into->nroutes, into->ndns, into->nnets,
		into->ndomains);
}

/* Read a whole file, terminated with a zero byte. */
static char *read_file(const char *file)
{
	char *text = NULL;
	size_t size = 0, i;
	ssize_t n = -1;
	int line = 1;
	FILE *f = fopen(file, "r");

	if (f)
		n = getdelim(&text, &size, '\0', f);
	if (!f || (n < 0 && ferror(f)))
		die("%s: %s", file, strerror(errno));
	fclose(f);
	if (n < 0) {
		free(text);
		return lex_strdup("");
	}
	if (n && !text[n - 1]) {
		for (i = 0; text[i]; i++)
			line += text[i] == '\n';
		lex_at(file, line);
		lex_fail("unexpected zero byte");
	}
	return text;
}

void conf_read(const char *file, struct conf *c)
{
	char *text = read_file(file);
	unsigned int seen;

	memset(c, 0, sizeof(*c));
	c->log_level = LOG_INFO;
	platform_defaults(c);
	c->digest = 0xcbf29ce484222325ull;
	conf_note_text(c, text, strlen(text));
	into = c;
	rules_start(c);
	lex_start(file, text);
	seen = scan_sections();
	lex_start(file, text);
	while (lex.tok == T_NEWLINE)
		lex_next();
	while (lex.tok != T_END) {
		int section = find_section();

		if (section == NSECTIONS)
			lex_fail("expected a section");
		lex_next();
		lex_open_block();
		sections[section].read();
		lex_close_block();
	}
	finish(seen);
	free(text);
	log_summary();
}
