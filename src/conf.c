// SPDX-License-Identifier: GPL-2.0-or-later
/* The configuration file: reading it, and refusing what does not hold together
 * with the line that is at fault. Nothing in the kernel is touched here.
 */
#define _GNU_SOURCE
#define pr_fmt(fmt) "config: " fmt
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <linux/rtnetlink.h>
#include "conf.h"
#include "hosts.h"
#include "lib/log.h"

#define MAPPED htonl(0xffff)
#define WORD_MAX 256
#define RULE_TEXT 120
#define VALUES_MAX 1024
#define DOMAIN_STEP 16
/* where the kernel has its rule for the table main */
#define RULE_MAIN 32766

enum token {
	T_WORD,
	T_OPEN,
	T_CLOSE,
	T_LPAREN,
	T_RPAREN,
	T_COMMA,
	T_EQUALS,
	T_ARROW,
	T_AND,
	T_NEWLINE,
	T_END,
};

enum kind {
	K_SKUID,
	K_SKGID,
	K_PROC,
	K_UNIT,
	K_IIFNAME,
	K_INBOUND,
	K_SMAC,
	K_SADDR,
	K_DADDR,
	K_DPORT,
	K_PROTO,
	K_DOMAIN,
	K_UNIX,
	K_COUNT,
};

enum { S_GLOBAL, S_INBOUND, S_OUTBOUND, S_SET, S_DNS, S_ROUTE, S_COUNT };

#define HOST_KINDS                                                     \
	(1u << K_SKUID | 1u << K_SKGID | 1u << K_PROC | 1u << K_UNIT | \
	 1u << K_UNIX)
#define DEVICE_KINDS \
	(1u << K_IIFNAME | 1u << K_INBOUND | 1u << K_SMAC | 1u << K_SADDR)
#define PACKET_KINDS (1u << K_DADDR | 1u << K_DPORT | 1u << K_PROTO)

static const char *const kind_names[K_COUNT] = {
	"skuid", "skgid", "proc",  "unit",  "iifname", "inbound", "smac",
	"saddr", "daddr", "dport", "proto", "domain",  "unix",
};

static const char *const section_names[S_COUNT] = {
	"global", "inbound", "outbound", "set", "dns", "route",
};

struct set {
	char name[SET_NAME];
	bool domain;
	bool used;
	__u64 bits;
	struct net *nets;
	size_t nnets;
	char *names;
	size_t names_len;
};

struct inline_name {
	char *name;
	__u64 bits;
};

static struct conf *into;
static const char *path;
static int line;
static int rule_line;
static int plain_line;
static int next_line;
static char *at;
/* where the token at hand and the rule at hand begin */
static const char *from;
static const char *rule_from;
static enum token tok;
static char word[WORD_MAX];

static struct set *sets;
static size_t nsets;
static char *matches[MATCH_MAX];
static int nmatches;
static __u64 domain_matches;
static struct inline_name *inline_names;
static size_t ninline_names;
static bool final_seen;
static int cache_line, rule_line;

static void fail(const char *fmt, ...)
{
	char text[2 * WORD_MAX];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	die("%s:%d: %s", path, line, text);
}

static void *grow(void *array, size_t n, size_t size)
{
	if (n & (n - 1))
		return array;
	array = reallocarray(array, n ? n * 2 : 1, size);
	if (!array)
		fail("out of memory");
	return array;
}

#define push(array, n)                                          \
	({                                                      \
		(array) = grow((array), (n), sizeof(*(array))); \
		&(array)[(n)++];                                \
	})

static char *copy(const char *s)
{
	char *c = strdup(s);

	if (!c)
		fail("out of memory");
	return c;
}

static void next(void)
{
	size_t n = 0;

	line = next_line;
	while (*at == ' ' || *at == '\t' || *at == '\r')
		at++;
	if (*at == '#')
		at += strcspn(at, "\n");
	from = at;
	switch (*at) {
	case '\0':
		tok = T_END;
		return;
	case '\n':
		next_line++;
		tok = T_NEWLINE;
		break;
	case '{':
		tok = T_OPEN;
		break;
	case '}':
		tok = T_CLOSE;
		break;
	case '(':
		tok = T_LPAREN;
		break;
	case ')':
		tok = T_RPAREN;
		break;
	case ',':
		tok = T_COMMA;
		break;
	case '=':
		tok = T_EQUALS;
		break;
	case '&':
		if (at[1] != '&')
			fail("unexpected &, conditions are joined with &&");
		at++;
		tok = T_AND;
		break;
	default:
		if (at[0] == '-' && at[1] == '>') {
			at++;
			tok = T_ARROW;
			break;
		}
		while (*at && !strchr(" \t\r\n{}(),=#&", *at) &&
		       !(at[0] == '-' && at[1] == '>')) {
			if (n == WORD_MAX - 1)
				fail("word is longer than %d characters",
				     WORD_MAX - 1);
			word[n++] = *at++;
		}
		word[n] = '\0';
		tok = T_WORD;
		return;
	}
	at++;
}

/* the token at hand, as the file has it */
static const char *token(void)
{
	static const char *const signs[] = {
		[T_END] = "end of file", [T_NEWLINE] = "end of line",
		[T_OPEN] = "{",		 [T_CLOSE] = "}",
		[T_LPAREN] = "(",	 [T_RPAREN] = ")",
		[T_COMMA] = ",",	 [T_EQUALS] = "=",
		[T_AND] = "&&",		 [T_ARROW] = "->",
	};

	return tok == T_WORD ? word : signs[tok];
}

static bool is(const char *s)
{
	return tok == T_WORD && !strcmp(word, s);
}

static void expect(enum token t, const char *what)
{
	if (tok != t)
		fail("expected %s", what);
	next();
}

static void end_line(void)
{
	if (tok != T_NEWLINE && tok != T_END)
		fail("expected end of line");
	while (tok == T_NEWLINE)
		next();
}

static void open_block(void)
{
	expect(T_OPEN, "{");
	end_line();
}

static bool closed(void)
{
	if (tok == T_END)
		fail("expected } before the end of the file");
	return tok == T_CLOSE;
}

static void close_block(void)
{
	next();
	end_line();
}

static void once(unsigned int *seen, int bit, const char *name)
{
	if (*seen & 1u << bit)
		fail("duplicate %s", name);
	*seen |= 1u << bit;
}

static bool number(const char *s, __u32 *value)
{
	unsigned long long n;
	bool hex = s[0] == '0' && (s[1] == 'x' || s[1] == 'X');
	char *end;

	if (hex ? !s[2] : (*s < '0' || *s > '9' || (*s == '0' && s[1])))
		return false;
	errno = 0;
	n = strtoull(s, &end, hex ? 16 : 10);
	if (*end || errno || n > 0xffffffff)
		return false;
	*value = n;
	return true;
}

static void one_value(const char *name)
{
	next();
	expect(T_EQUALS, "=");
	if (tok != T_WORD)
		fail("missing value for %s", name);
}

static __u32 number_value(const char *name)
{
	__u32 n;

	one_value(name);
	if (!number(word, &n))
		fail("%s: not a number", word);
	next();
	end_line();
	return n;
}

bool conf_parse_ip(const char *s, struct ip *ip)
{
	struct in_addr v4;

	if (inet_pton(AF_INET, s, &v4) == 1) {
		ip->a[0] = 0;
		ip->a[1] = 0;
		ip->a[2] = MAPPED;
		ip->a[3] = v4.s_addr;
		return true;
	}
	return inet_pton(AF_INET6, s, ip) == 1;
}

static bool parse_net(const char *s, struct net *net)
{
	char buf[WORD_MAX], *slash;
	unsigned int bits, i;
	__u32 len;

	snprintf(buf, sizeof(buf), "%s", s);
	slash = strchr(buf, '/');
	if (slash)
		*slash = '\0';
	if (!conf_parse_ip(buf, &net->ip))
		return false;
	net->v4 = !strchr(buf, ':');
	bits = net->v4 ? 32 : 128;
	len = bits;
	if (slash && (!number(slash + 1, &len) || len > bits))
		return false;
	net->len = len;
	for (i = net->v4 ? 96 + len : len; i < 128; i++)
		if (ntohl(net->ip.a[i / 32]) & 1u << (31 - i % 32))
			return false;
	return true;
}

static bool parse_port(const char *s, __u16 *port)
{
	__u32 n;

	if (!number(s, &n) || !n || n > 65535)
		return false;
	*port = n;
	return true;
}

/* an address, or an address and a port: 1.2.3.4:53, [2001:db8::1]:53 */
static bool parse_endpoint(const char *s, struct endpoint *e)
{
	char buf[WORD_MAX], *host = buf, *port = NULL;
	__u16 p = 53;

	snprintf(buf, sizeof(buf), "%s", s);
	if (buf[0] == '[') {
		host = buf + 1;
		port = strchr(host, ']');
		if (!port)
			return false;
		*port++ = '\0';
		if (!strchr(host, ':') || (*port && *port != ':'))
			return false;
		port = *port ? port + 1 : NULL;
	} else {
		port = strchr(buf, ':');
		if (port && strchr(port + 1, ':'))
			port = NULL;
		if (port)
			*port++ = '\0';
	}
	if (port && !parse_port(port, &p))
		return false;
	e->port = htons(p);
	e->pad = 0;
	return conf_parse_ip(host, &e->ip);
}

/* lower case, without the final dot */
static bool parse_domain(const char *s, char *name)
{
	size_t n = strlen(s), i, label = 0;

	if (n && s[n - 1] == '.')
		n--;
	if (!n || n > 253)
		return false;
	for (i = 0; i < n; i++) {
		char c = s[i];

		if (c >= 'A' && c <= 'Z')
			c += 'a' - 'A';
		if (c == '.') {
			if (!label)
				return false;
			label = 0;
		} else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			   c == '-' || c == '_') {
			if (++label > 63)
				return false;
		} else {
			return false;
		}
		name[i] = c;
	}
	name[n] = '\0';
	return label;
}

static __u32 user_id(const char *s)
{
	struct passwd *pw = getpwnam(s);
	__u32 id;

	if (pw)
		return pw->pw_uid;
	if (!number(s, &id))
		fail("failed to resolve user '%s'", s);
	return id;
}

static __u32 group_id(const char *s)
{
	struct group *gr = getgrnam(s);
	__u32 id;

	if (gr)
		return gr->gr_gid;
	if (!number(s, &id))
		fail("failed to resolve group '%s'", s);
	return id;
}

static void parse_marks(void)
{
	static const char *const names[] = { "tproxy", "direct", "hijack" };
	__u32 *const marks[] = { &into->mark_tproxy, &into->mark_direct,
				 &into->mark_hijack };
	const int n = sizeof(names) / sizeof(names[0]);
	unsigned int seen = 0;
	int i, j;

	next();
	open_block();
	while (!closed()) {
		for (i = 0; i < n && !is(names[i]); i++)
			;
		if (i == n)
			fail("unknown key '%s' in mark, expected tproxy, direct, hijack",
			     token());
		once(&seen, i, names[i]);
		*marks[i] = number_value(names[i]);
		if (!*marks[i])
			fail("mark cannot be 0");
	}
	for (i = 0; i < n; i++)
		for (j = 0; j < i; j++)
			if (*marks[i] && *marks[i] == *marks[j])
				fail("the marks must differ");
	close_block();
}

static __u32 table_value(void)
{
	__u32 table = number_value("table");

	if (!table || (table >= RT_TABLE_DEFAULT && table <= RT_TABLE_LOCAL))
		fail("table %u is reserved by the kernel", table);
	return table;
}

static void parse_rule_numbers(void)
{
	unsigned int seen = 0;

	next();
	open_block();
	while (!closed()) {
		if (is("priority")) {
			once(&seen, 0, "priority");
			into->rule_priority = number_value("priority");
			if (!into->rule_priority || into->rule_priority > 32765)
				fail("priority %u: between 1 and 32765",
				     into->rule_priority);
		} else if (is("table")) {
			once(&seen, 1, "table");
			into->rule_table = table_value();
		} else {
			fail("unknown key '%s' in rule, expected priority, table",
			     token());
		}
	}
	if (!(seen & 1))
		fail("missing priority in rule");
	close_block();
}

static bool is_v4(const struct ip *ip)
{
	return !ip->a[0] && !ip->a[1] && ip->a[2] == MAPPED;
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

	if (tok != T_WORD)
		fail("expected an address");
	if (!conf_parse_ip(word, &ip))
		fail("%s: not an address", word);
	next();
	return ip;
}

static __u16 port_value(void)
{
	__u16 port;

	one_value("port");
	if (!parse_port(word, &port))
		fail("%s: not a port", word);
	next();
	end_line();
	return port;
}

/* The page has no login: it is served to this host only. */
static void parse_monitor(void)
{
	unsigned int seen = 0;
	char text[WORD_MAX];

	next();
	open_block();
	while (!closed()) {
		if (is("address")) {
			once(&seen, 0, "address");
			one_value("address");
			strcpy(text, word);
			into->monitor.ip = address_value();
			if (!is_loopback(&into->monitor.ip))
				fail("%s: the monitor listens on a loopback address",
				     text);
			end_line();
		} else if (is("port")) {
			once(&seen, 1, "port");
			into->monitor.port = htons(port_value());
		} else if (is("geoip")) {
			once(&seen, 2, "geoip");
			one_value("geoip");
			if ((size_t)snprintf(into->geoip, sizeof(into->geoip),
					     "%s%s",
					     word[0] == '/' ? "" : DATA_DIR "/",
					     word) >= sizeof(into->geoip))
				fail("%s: a path of %zu bytes at most", word,
				     sizeof(into->geoip) - 1);
			next();
			end_line();
		} else if (is("listen")) {
			fail("listen is now address and port");
		} else {
			fail("unknown key '%s' in monitor, expected address, port, geoip",
			     token());
		}
	}
	if ((seen & 3) != 3)
		fail("missing address or port in monitor");
	into->monitor_uid = user_id(MONITOR_USER);
	close_block();
}

/* What the kernel lets an interface be called, net/core/dev.c:dev_valid_name()
 * and __dev_alloc_name(): a % never stays, and \xa0 is a space to it.
 */
static bool interface_name(const char *s)
{
	return *s && strlen(s) < IF_NAMESIZE && !strpbrk(s, "/:%\v\f\xa0") &&
	       strcmp(s, ".") && strcmp(s, "..");
}

/* A name of the file: of one interface, or with a * at its end, and there only,
 * of all whose names begin so.
 */
static void check_ifname(const char *s, bool wildcard)
{
	size_t n = strcspn(s, "*?[]");

	if (!interface_name(s))
		fail("%s: not an interface name", s);
	if (!s[n])
		return;
	if (!wildcard)
		fail("%s: expected the name of one interface, without wildcards",
		     s);
	if (strcmp(s + n, "*"))
		fail("%s: the only wildcard is a * at the end", s);
	if (!n)
		fail("*: expected the beginning of the names before it");
}

bool conf_ifname_matches(const char *pattern, const char *ifname)
{
	size_t n = strlen(pattern) - 1;

	return pattern[n] == '*' ? !strncmp(pattern, ifname, n) :
				   !strcmp(pattern, ifname);
}

bool conf_in_lan(const struct conf *c, const char *ifname)
{
	size_t i;

	for (i = 0; i < c->nlans; i++)
		if (conf_ifname_matches(c->lans[i], ifname))
			return true;
	return false;
}

__u64 conf_ifname_bits(const struct conf *c, const char *ifname)
{
	__u64 bits = 0;
	size_t i;

	for (i = 0; i < c->nifs; i++)
		if (conf_ifname_matches(c->ifs[i].name, ifname))
			bits |= c->ifs[i].bits;
	return bits;
}

static void check_lan(const char *s)
{
	size_t i;

	check_ifname(s, true);
	if (conf_ifname_matches(s, "lo"))
		fail("%s: lo cannot be specified in lan", s);
	for (i = 0; i < into->nlans; i++) {
		if (!strcmp(into->lans[i], s))
			fail("duplicate %s", s);
		if (conf_ifname_matches(into->lans[i], s) ||
		    conf_ifname_matches(s, into->lans[i]))
			fail("%s and %s in lan overlap", into->lans[i], s);
	}
}

/* The interfaces whose devices have this machine as their router. */
static void parse_lan(void)
{
	one_value("lan");
	for (;;) {
		if (tok != T_WORD)
			fail("expected the name of an interface");
		check_lan(word);
		if (into->nlans == LAN_MAX)
			fail("more than %d interfaces in lan", LAN_MAX);
		strcpy(*push(into->lans, into->nlans), word);
		next();
		if (tok != T_COMMA)
			break;
		next();
	}
	end_line();
}

static void parse_log_level(void)
{
	int i;

	one_value("log-level");
	for (i = 0; log_levels[i] && !is(log_levels[i]); i++)
		;
	if (!log_levels[i])
		fail("unknown level '%s', expected err, warning, notice, info, debug",
		     word);
	into->log_level = LOG_ERR + i;
	next();
	end_line();
}

static void parse_global(void)
{
	unsigned int seen = 0;

	while (!closed()) {
		if (is("lan")) {
			once(&seen, 4, "lan");
			parse_lan();
		} else if (is("dns-cache")) {
			once(&seen, 5, "dns-cache");
			cache_line = line;
			into->dns_cache = number_value("dns-cache");
			if (!into->dns_cache || into->dns_cache > 65536) {
				line = cache_line;
				fail("dns-cache %u: between 1 and 65536 answers",
				     into->dns_cache);
			}
		} else if (is("not-ready")) {
			once(&seen, 0, "not-ready");
			one_value("not-ready");
			if (!is("reject"))
				fail("not-ready takes reject");
			into->not_ready_reject = true;
			next();
			end_line();
		} else if (is("log-level")) {
			once(&seen, 6, "log-level");
			parse_log_level();
		} else if (is("mark")) {
			once(&seen, 1, "mark");
			parse_marks();
		} else if (is("rule")) {
			once(&seen, 2, "rule");
			rule_line = line;
			parse_rule_numbers();
		} else if (is("monitor")) {
			once(&seen, 3, "monitor");
			parse_monitor();
		} else {
			fail("unknown key '%s' in section global, expected not-ready, log-level, lan, dns-cache, mark, rule, monitor",
			     token());
		}
	}
	if (!into->mark_tproxy != !into->rule_table)
		fail("mark { tproxy } and rule { table } must be specified together");
	close_block();
}

static int find_out(const char *name)
{
	int i;

	for (i = 0; i < into->nouts; i++)
		if (!strcmp(into->outs[i].name, name))
			return i;
	return -1;
}

static void parse_dns_servers(struct conf_out *o)
{
	bool none = false;

	one_value("dns");
	for (;;) {
		if (tok != T_WORD)
			fail("expected a resolver's address");
		if (!strcmp(word, "none")) {
			none = true;
		} else {
			if (o->ndns == DNS_MAX)
				fail("more than %d resolvers", DNS_MAX);
			if (!parse_endpoint(word, &o->dns[o->ndns++]))
				fail("%s: not an address", word);
		}
		next();
		if (tok != T_COMMA)
			break;
		next();
	}
	if (none && o->ndns)
		fail("none cannot be specified with other values");
	end_line();
}

static bool base64(char c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
	       (c >= '0' && c <= '9') || c == '+' || c == '/';
}

bool conf_read_key(const char *file, char key[KEY_TEXT + 1], const char **why)
{
	int fd = open(file, O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK), i;
	struct stat st;
	char end;
	bool ok;

	*why = NULL;
	if (fd < 0 || fstat(fd, &st))
		*why = strerror(errno);
	else if (!S_ISREG(st.st_mode))
		*why = "not a file";
	else if ((st.st_uid && st.st_uid != geteuid()) || st.st_mode & 077)
		*why = "others can read or change this key: chown root and chmod 600";
	ok = !*why && read(fd, key, KEY_TEXT) == KEY_TEXT &&
	     (!read(fd, &end, 1) || (end == '\n' && !read(fd, &end, 1)));
	if (fd >= 0)
		close(fd);
	/* 256 bits: the last character has four of them */
	for (i = 0; ok && i < KEY_TEXT - 1; i++)
		ok = base64(key[i]);
	key[KEY_TEXT] = '\0';
	if (*why || (ok && key[KEY_TEXT - 1] == '=' &&
		     strchr("AEIMQUYcgkosw048", key[KEY_TEXT - 2])))
		return !*why;
	*why = "not a key, one is made by: openssl rand -base64 32";
	return false;
}

static char *key_value(void)
{
	char key[KEY_TEXT + 1], *file;
	const char *why;

	one_value("key");
	if (asprintf(&file, "%s%s", word[0] == '/' ? "" : CONF_DIR "/", word) <
	    0)
		fail("out of memory");
	if (!conf_read_key(file, key, &why))
		fail("%s: %s", file, why);
	explicit_bzero(key, sizeof(key));
	next();
	end_line();
	return file;
}

static void shadowsocks_value(void)
{
	if (!is("shadowsocks"))
		fail("unknown type '%s', expected shadowsocks", word);
	next();
	end_line();
}

static struct conf_in *find_in(const char *name)
{
	size_t i;

	for (i = 0; i < into->nins; i++)
		if (!strcmp(into->ins[i].name.s, name))
			return &into->ins[i];
	return NULL;
}

static bool everywhere(const struct ip *ip)
{
	return !ip->a[0] && !ip->a[1] && !ip->a[3] &&
	       (!ip->a[2] || ip->a[2] == MAPPED);
}

/* Whether who listens on a hears what is sent to b. */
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

static const char *ip_text(char text[INET6_ADDRSTRLEN], const struct ip *ip)
{
	return is_v4(ip) ?
		       inet_ntop(AF_INET, &ip->a[3], text, INET6_ADDRSTRLEN) :
		       inet_ntop(AF_INET6, ip->a, text, INET6_ADDRSTRLEN);
}

static void parse_listen_addresses(struct conf_in *in)
{
	char one[INET6_ADDRSTRLEN], all[INET6_ADDRSTRLEN];
	const struct ip *a;
	struct ip ip;

	one_value("address");
	for (;;) {
		if (in->naddrs == LISTEN_MAX)
			fail("more than %d addresses", LISTEN_MAX);
		ip = address_value();
		for (a = in->addrs; a < in->addrs + in->naddrs; a++) {
			bool by = covers(a, &ip);

			if (by || covers(&ip, a))
				fail("inbound %s: %s is in %s already",
				     in->name.s, ip_text(one, by ? &ip : a),
				     ip_text(all, by ? a : &ip));
		}
		in->addrs[in->naddrs++] = ip;
		if (tok != T_COMMA)
			break;
		next();
	}
	end_line();
}

static void parse_inbound(struct conf_in *in)
{
	enum { TYPE, ADDRESS, PORT, KEY };
	const struct conf_in *other;
	unsigned int seen = 0;

	open_block();
	while (!closed()) {
		if (is("type")) {
			once(&seen, TYPE, "type");
			one_value("type");
			shadowsocks_value();
		} else if (is("address")) {
			once(&seen, ADDRESS, "address");
			parse_listen_addresses(in);
		} else if (is("port")) {
			once(&seen, PORT, "port");
			in->port = port_value();
		} else if (is("key")) {
			once(&seen, KEY, "key");
			in->key = key_value();
		} else if (is("listen")) {
			fail("listen is now address and port");
		} else {
			fail("unknown key '%s' in inbound, expected type, address, port, key",
			     token());
		}
	}
	if (!(seen & 1u << TYPE))
		fail("inbound %s: missing type", in->name.s);
	if (!in->port)
		fail("inbound %s: missing port", in->name.s);
	if (!in->key)
		fail("inbound %s: missing key", in->name.s);
	for (other = into->ins; other < in; other++)
		if (collide(other, in))
			fail("inbound %s: listens where %s does", in->name.s,
			     other->name.s);
	close_block();
}

/* The name of an inbound or an outbound. */
static void check_name(const char *what, size_t size)
{
	if (tok != T_WORD)
		fail("expected the name of an %s", what);
	if (strlen(word) >= size)
		fail("%s: name is longer than %zu characters", word, size - 1);
}

static void parse_inbounds(void)
{
	struct conf_in *in;

	while (!closed()) {
		check_name("inbound", INBOUND_NAME);
		if (find_in(word))
			fail("duplicate inbound %s", word);
		in = push(into->ins, into->nins);
		memset(in, 0, sizeof(*in));
		strcpy(in->name.s, word);
		next();
		parse_inbound(in);
	}
	if (into->nins)
		into->server_uid = user_id(SERVER_USER);
	close_block();
}

/* What ends in a number is an address that is wrong: RFC 3696 2. */
static bool ends_in_number(const char *name)
{
	const char *dot = strrchr(name, '.'), *last = dot ? dot + 1 : name;

	return !last[strspn(last, "0123456789")];
}

static void parse_server(struct conf_out *o)
{
	char name[WORD_MAX];

	if (conf_parse_ip(word, &o->server.ip))
		return;
	if (!parse_domain(word, name) || ends_in_number(name))
		fail("%s: neither an address nor a name", word);
	o->host = copy(name);
	hosts_find(HOSTS_PATH, name, &o->server.ip);
}

static void parse_server_resolver(struct conf_out *o)
{
	one_value("server_resolver");
	check_name("outbound", OUT_NAME);
	strcpy(o->resolver, word);
	next();
	end_line();
}

/* Of what is of type direct alone: the way to a proxy cannot be asked for
 * through a proxy.
 */
static void find_resolver(struct conf_out *o)
{
	struct conf_out *r;
	int i;

	if (!o->resolver[0]) {
		if (o->host &&
		    !memcmp(&o->server.ip, &(struct ip){}, sizeof(struct ip)))
			fail("outbound %s: %s is not in " HOSTS_PATH
			     " and there is no server_resolver",
			     o->name, o->host);
		return;
	}
	i = find_out(o->resolver);
	if (i < 0)
		fail("outbound %s: server_resolver: unknown outbound '%s'",
		     o->name, o->resolver);
	r = &into->outs[i];
	if (r->port)
		fail("outbound %s: server_resolver: outbound %s is not of type direct",
		     o->name, r->name);
	if (!r->ndns)
		fail("outbound %s: server_resolver: outbound %s has dns = none",
		     o->name, r->name);
	r->used = true;
	if (o->host)
		into->resolves = true;
}

static void parse_oifname(struct conf_out *o)
{
	one_value("oifname");
	check_ifname(word, false);
	if (!strcmp(word, "lo") || conf_in_lan(into, word))
		fail("%s cannot be specified in oifname%s", word,
		     strcmp(word, "lo") ? ", it is in lan" : "");
	strcpy(o->oifname, word);
	next();
	end_line();
}

/* What is sent by one interface alone has a mark and a table of its own. */
static void check_oifname(const struct conf_out *o)
{
	const struct conf_out *other;
	int i;

	if (!o->oifname[0] && !o->mark && !o->table)
		return;
	if (o->tproxy || o->shadowsocks)
		fail("outbound %s: type %s takes no oifname, mark or table",
		     o->name, o->tproxy ? "tproxy" : "shadowsocks");
	if (!o->oifname[0] || !o->mark || !o->table)
		fail("outbound %s: oifname, mark and table must be specified together",
		     o->name);
	/* the next one is taken as well */
	if (!into->rule_priority)
		fail("outbound %s: oifname needs rule { priority } in global",
		     o->name);
	if (into->rule_priority >= RULE_MAIN - 1)
		fail("outbound %s: oifname needs a priority below %u, not %u",
		     o->name, RULE_MAIN - 1, into->rule_priority);
	if (o->mark == into->mark_tproxy || o->mark == into->mark_direct ||
	    o->mark == into->mark_hijack)
		fail("outbound %s: mark %u is one of global", o->name, o->mark);
	if (o->table == into->rule_table)
		fail("outbound %s: table %u is that of rule in global", o->name,
		     o->table);
	for (other = into->outs; other < o; other++)
		if (other->mark == o->mark || other->table == o->table)
			fail("outbound %s: %s %u is taken by outbound %s",
			     o->name, other->mark == o->mark ? "mark" : "table",
			     other->mark == o->mark ? o->mark : o->table,
			     other->name);
	for (i = 0; i < o->ndns; i++)
		if (is_loopback(&o->dns[i].ip))
			fail("outbound %s: a resolver of this host asks others by any interface, not by %s",
			     o->name, o->oifname);
}

static void parse_outbound(struct conf_out *o)
{
	enum {
		TYPE,
		PORT,
		DNS,
		OWNER,
		SERVER,
		SERVER_PORT,
		RESOLVER,
		KEY,
		OIFNAME,
		MARK,
		TABLE
	};
	const unsigned int remote = 1u << SERVER | 1u << SERVER_PORT |
				    1u << KEY;
	unsigned int seen = 0;
	const char *type;
	bool proxy;
	int i;

	open_block();
	while (!closed()) {
		if (is("type")) {
			once(&seen, TYPE, "type");
			one_value("type");
			o->tproxy = is("tproxy");
			o->shadowsocks = is("shadowsocks");
			if (!is("direct") && !o->tproxy && !o->shadowsocks)
				fail("unknown type '%s', expected direct, tproxy, shadowsocks",
				     word);
			next();
			end_line();
		} else if (is("port")) {
			once(&seen, PORT, "port");
			one_value("port");
			if (!parse_port(word, &o->port))
				fail("%s: not a port", word);
			for (i = 0; i < into->nouts; i++)
				if (into->outs[i].port == o->port)
					fail("port %u is taken by outbound %s",
					     o->port, into->outs[i].name);
			next();
			end_line();
		} else if (is("dns")) {
			once(&seen, DNS, "dns");
			parse_dns_servers(o);
		} else if (is("owner")) {
			once(&seen, OWNER, "owner");
			one_value("owner");
			o->owner = user_id(word);
			o->owned = true;
			next();
			end_line();
		} else if (is("server")) {
			once(&seen, SERVER, "server");
			one_value("server");
			parse_server(o);
			next();
			end_line();
		} else if (is("server_port")) {
			once(&seen, SERVER_PORT, "server_port");
			one_value("server_port");
			if (!parse_port(word, &o->server.port))
				fail("%s: not a port", word);
			o->server.port = htons(o->server.port);
			next();
			end_line();
		} else if (is("server_resolver")) {
			once(&seen, RESOLVER, "server_resolver");
			parse_server_resolver(o);
		} else if (is("key")) {
			once(&seen, KEY, "key");
			o->key = key_value();
		} else if (is("oifname")) {
			once(&seen, OIFNAME, "oifname");
			parse_oifname(o);
		} else if (is("mark")) {
			once(&seen, MARK, "mark");
			o->mark = number_value("mark");
			if (!o->mark)
				fail("mark cannot be 0");
		} else if (is("table")) {
			once(&seen, TABLE, "table");
			o->table = table_value();
		} else {
			fail("unknown key '%s' in outbound, expected type, port, dns, owner, server, server_port, server_resolver, key, oifname, mark, table",
			     token());
		}
	}
	if (!(seen & 1u << TYPE))
		fail("outbound %s: missing type", o->name);
	if (!(seen & 1u << DNS))
		fail("outbound %s: missing dns", o->name);
	type = o->tproxy ? "tproxy" : o->shadowsocks ? "shadowsocks" : "direct";
	proxy = o->tproxy || o->shadowsocks;
	if (proxy && !o->port)
		fail("outbound %s: type %s needs a port", o->name, type);
	if (!proxy && o->port)
		fail("outbound %s: type %s takes no port", o->name, type);
	if (!o->tproxy && o->owned)
		fail("outbound %s: type %s takes no owner", o->name, type);
	if (o->shadowsocks && (seen & remote) != remote)
		fail("outbound %s: type %s needs server, server_port and key",
		     o->name, type);
	if (!o->shadowsocks && seen & (remote | 1u << RESOLVER))
		fail("outbound %s: type %s takes no server, server_port, server_resolver or key",
		     o->name, type);
	if (proxy && !into->mark_tproxy)
		fail("outbound %s: type %s needs mark { tproxy } in global",
		     o->name, type);
	if (proxy && !into->rule_table)
		fail("outbound %s: type %s needs rule { priority, table } in global",
		     o->name, type);
	if (o->shadowsocks) {
		o->owned = true;
		o->owner = into->client_uid = user_id(CLIENT_USER);
	}
	check_oifname(o);
	close_block();
}

static void parse_outbounds(void)
{
	static const char *const reserved[] = { "reject", "hijack", "pass",
						"final" };
	struct conf_out *o;
	unsigned int i;

	while (!closed()) {
		check_name("outbound", OUT_NAME);
		for (i = 0; i < sizeof(reserved) / sizeof(reserved[0]); i++)
			if (is(reserved[i]))
				fail("%s cannot name an outbound", word);
		if (find_out(word) >= 0)
			fail("duplicate outbound %s", word);
		if (into->nouts == OUT_MAX)
			fail("more than %d outbounds", OUT_MAX);
		o = &into->outs[into->nouts];
		strcpy(o->name, word);
		next();
		parse_outbound(o);
		into->nouts++;
	}
	for (o = into->outs; o < into->outs + into->nouts; o++)
		find_resolver(o);
	close_block();
}

static struct set *find_set(const char *name, bool domain)
{
	size_t i;

	for (i = 0; i < nsets; i++)
		if (sets[i].domain == domain && !strcmp(sets[i].name, name))
			return &sets[i];
	return NULL;
}

static void add_element(struct set *set, const char *s)
{
	char name[WORD_MAX];
	size_t n;

	if (!set->domain) {
		if (!parse_net(s, push(set->nets, set->nnets)))
			fail("%s: not an address or a prefix", s);
		return;
	}
	if (!parse_domain(s, name))
		fail("%s: not a domain", s);
	n = strlen(name) + 1;
	set->names = realloc(set->names, set->names_len + n);
	if (!set->names)
		fail("out of memory");
	memcpy(set->names + set->names_len, name, n);
	set->names_len += n;
}

/* FNV-1a */
static void note_text(const char *s, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		into->digest = (into->digest ^ (__u8)s[i]) * 0x100000001b3;
}

static void add_file(struct set *set, const char *name)
{
	const char *was_path = path;
	char full[WORD_MAX + sizeof(DATA_DIR)], *text = NULL, *item;
	size_t size = 0, n = 0;
	int was_line = line;
	FILE *f;

	snprintf(full, sizeof(full), "%s%s", name[0] == '/' ? "" : DATA_DIR "/",
		 name);
	f = fopen(full, "r");
	if (!f)
		fail("%s: %s", full, strerror(errno));
	path = full;
	line = 0;
	while (getline(&text, &size, f) > 0) {
		line++;
		note_text(text, strlen(text));
		text[strcspn(text, "#\n")] = '\0';
		item = text + strspn(text, " \t\r");
		item[strcspn(item, " \t\r")] = '\0';
		if (!*item)
			continue;
		add_element(set, item);
		n++;
	}
	if (ferror(f))
		fail("%s", strerror(errno));
	free(text);
	fclose(f);
	pr_info("%s %s: %zu lines from %s", set->domain ? "domain" : "ipset",
		set->name, n, full);
	path = was_path;
	line = was_line;
}

static void parse_sets(void)
{
	char item[WORD_MAX];
	struct set *set;
	bool domain;

	while (!closed()) {
		if (!is("ipset") && !is("domain"))
			fail("%s: a set is declared as ipset or as domain",
			     token());
		domain = is("domain");
		next();
		if (tok != T_WORD)
			fail("expected the name of the set");
		if (strlen(word) >= SET_NAME)
			fail("%s: name is longer than %d characters", word,
			     SET_NAME - 1);
		if (find_set(word, domain))
			fail("duplicate %s %s", domain ? "domain" : "ipset",
			     word);
		set = push(sets, nsets);
		memset(set, 0, sizeof(*set));
		strcpy(set->name, word);
		set->domain = domain;
		next();
		expect(T_OPEN, "{");
		for (;;) {
			while (tok == T_NEWLINE)
				next();
			if (closed())
				break;
			if (tok != T_WORD)
				fail("expected an element or }");
			strcpy(item, word);
			next();
			if (strcmp(item, "file") || tok != T_LPAREN) {
				add_element(set, item);
				continue;
			}
			next();
			if (tok != T_WORD)
				fail("expected the path of a file");
			strcpy(item, word);
			next();
			expect(T_RPAREN, ")");
			add_file(set, item);
		}
		close_block();
	}
	close_block();
}

static void add_id(struct id_bits **ids, size_t *n, __u32 id, __u64 bit)
{
	struct id_bits *e;
	size_t i;

	for (i = 0; i < *n; i++) {
		if ((*ids)[i].id == id) {
			(*ids)[i].bits |= bit;
			return;
		}
	}
	e = push(*ids, *n);
	e->id = id;
	e->bits = bit;
}

_Static_assert(WORD_MAX <= UNIT_NAME, "a word fits the name of a unit");

static bool unit_name(const char *v)
{
	static const char *const ends[] = { ".service", ".scope", ".slice" };
	size_t len = strlen(v), end, i;

	for (i = 0; i < sizeof(ends) / sizeof(ends[0]); i++) {
		end = strlen(ends[i]);
		if (len > end && !strcmp(v + len - end, ends[i]))
			return true;
	}
	return false;
}

static void apply(enum kind kind, const char *v, __u64 bit)
{
	struct proc_bits *proc;
	struct unit_bits *unit;
	struct port_bits *ports;
	struct unix_bits *sock;
	struct inline_name *inl;
	struct conf_in *in;
	struct mac_bits *mac;
	struct net_bits *net;
	struct if_bits *ifc;
	char name[WORD_MAX];
	struct set *set;
	const char *dash;
	size_t i;
	int n;

	switch (kind) {
	case K_SKUID:
		add_id(&into->uids, &into->nuids, user_id(v), bit);
		break;
	case K_SKGID:
		add_id(&into->gids, &into->ngids, group_id(v), bit);
		break;
	case K_PROC:
		if (strlen(v) >= PROC_NAME)
			fail("%s: too long for proc(): %d bytes at most", v,
			     PROC_NAME - 1);
		if (strchr(v, '/'))
			fail("%s: proc() takes the name of the program's file, without its directory",
			     v);
		for (i = 0; i < into->nprocs; i++) {
			if (!strcmp(into->procs[i].name.s, v)) {
				into->procs[i].bits |= bit;
				return;
			}
		}
		proc = push(into->procs, into->nprocs);
		memset(proc, 0, sizeof(*proc));
		strcpy(proc->name.s, v);
		proc->bits = bit;
		break;
	case K_UNIT:
		if (strchr(v, '/'))
			fail("%s: unit() takes the unit's name without the path to it",
			     v);
		if (!unit_name(v))
			fail("%s: unit() takes a unit's whole name, one that ends in .service, .scope or .slice",
			     v);
		for (i = 0; i < into->nunits; i++) {
			if (!strcmp(into->units[i].name.s, v)) {
				into->units[i].bits |= bit;
				return;
			}
		}
		unit = push(into->units, into->nunits);
		memset(unit, 0, sizeof(*unit));
		strcpy(unit->name.s, v);
		unit->bits = bit;
		break;
	case K_IIFNAME:
		check_ifname(v, true);
		if (!conf_in_lan(into, v))
			fail("iifname(%s): %s is not in lan", v, v);
		for (i = 0; i < into->nifs; i++) {
			if (!strcmp(into->ifs[i].name, v)) {
				into->ifs[i].bits |= bit;
				return;
			}
		}
		ifc = push(into->ifs, into->nifs);
		strcpy(ifc->name, v);
		ifc->bits = bit;
		break;
	case K_INBOUND:
		in = find_in(v);
		if (!in)
			fail("unknown inbound '%s'", v);
		in->bits |= bit;
		break;
	case K_SMAC:
		mac = push(into->macs, into->nmacs);
		memset(mac, 0, sizeof(*mac));
		if (sscanf(v, "%2hhx:%2hhx:%2hhx:%2hhx:%2hhx:%2hhx%n",
			   &mac->mac.a[0], &mac->mac.a[1], &mac->mac.a[2],
			   &mac->mac.a[3], &mac->mac.a[4], &mac->mac.a[5],
			   &n) != 6 ||
		    v[n] || strlen(v) != 17)
			fail("%s: not a MAC address", v);
		mac->bits = bit;
		break;
	case K_SADDR:
	case K_DADDR:
		if (kind == K_SADDR)
			into->saddr_mask |= bit;
		else
			into->daddr_mask |= bit;
		if (v[0] == '@') {
			set = find_set(v + 1, false);
			if (!set)
				fail("unknown ipset '%s'", v);
			set->used = true;
			set->bits |= bit;
			break;
		}
		net = push(into->nets, into->nnets);
		if (!parse_net(v, &net->net))
			fail("%s: not an address or a prefix", v);
		net->bits = bit;
		break;
	case K_DPORT:
		ports = push(into->ports, into->nports);
		snprintf(name, sizeof(name), "%s", v);
		dash = strchr(v, '-');
		if (dash)
			name[dash - v] = '\0';
		if (!parse_port(name, &ports->lo) ||
		    !parse_port(dash ? dash + 1 : name, &ports->hi) ||
		    ports->lo > ports->hi)
			fail("%s: not a port or a range of ports", v);
		ports->bits = bit;
		break;
	case K_PROTO:
		if (!strcmp(v, "tcp"))
			into->tcp_bits |= bit;
		else if (!strcmp(v, "udp"))
			into->udp_bits |= bit;
		else
			fail("%s: not a protocol: tcp, udp", v);
		break;
	case K_DOMAIN:
		if (v[0] == '@') {
			set = find_set(v + 1, true);
			if (!set)
				fail("unknown domain set '%s'", v);
			set->used = true;
			set->bits |= bit;
			break;
		}
		if (!parse_domain(v, name))
			fail("%s: not a domain", v);
		inl = push(inline_names, ninline_names);
		inl->name = copy(name);
		inl->bits = bit;
		break;
	case K_UNIX:
		if (v[0] != '/')
			fail("%s: not an absolute path", v);
		if (strlen(v) >= UNIX_PATH)
			fail("%s: too long for unix(): %d bytes at most", v,
			     UNIX_PATH - 1);
		for (i = 0; i < into->nunixes; i++) {
			if (!strcmp(into->unixes[i].path.s, v)) {
				into->unixes[i].bits |= bit;
				return;
			}
		}
		sock = push(into->unixes, into->nunixes);
		memset(sock, 0, sizeof(*sock));
		strcpy(sock->path.s, v);
		sock->bits = bit;
		break;
	case K_COUNT:
		break;
	}
}

/* The bit of a condition by its text, a new one if it is the first of its kind. */
static __u64 match_bit(char *text, bool *known)
{
	int i;

	for (i = 0; i < nmatches; i++) {
		if (!strcmp(matches[i], text)) {
			free(text);
			*known = true;
			return 1ull << i;
		}
	}
	if (nmatches == MATCH_MAX)
		fail("more than %d different conditions", MATCH_MAX);
	matches[nmatches] = text;
	*known = false;
	return 1ull << nmatches++;
}

/* What is known of an address may come from several names, so that a rule must
 * not find one of its domain() met by one of them and one by another. Those of
 * a rule with must have a bit that no other rule looks at: another rule goes by
 * the last name alone.
 */
static __u64 join_domains(__u64 match, bool must)
{
	__u64 need = match & domain_matches, bit;
	bool known;
	char *text;

	if (!must && !(need & (need - 1)))
		return match;
	if (asprintf(&text, "%llx%s", (unsigned long long)need,
		     must ? " must" : "") < 0)
		fail("out of memory");
	bit = match_bit(text, &known);
	if (!known)
		into->joined[into->njoined++] = (struct joined){ need, bit };
	if (must)
		into->must |= bit;
	return (match & ~need) | bit;
}

static __u64 condition(bool dns, unsigned int *kinds)
{
	static char values[VALUES_MAX][WORD_MAX];
	char *text = NULL;
	size_t size = 0;
	int kind, n = 0, i;
	bool known;
	__u64 bit;
	FILE *canon;

	for (kind = 0; kind < K_COUNT && !is(kind_names[kind]); kind++)
		;
	if (kind == K_COUNT)
		fail("unknown condition '%s'", token());
	if (dns && kind == K_DOMAIN)
		fail("domain() is not known before a query is hijacked");
	if (!dns && kind == K_DOMAIN && !into->hijacks)
		fail("domain() needs a dns section that hijacks queries");
	if (!dns && kind == K_UNIX)
		fail("unix() belongs to dns");
	next();
	expect(T_LPAREN, "(");
	if (tok == T_RPAREN)
		fail("expected a value");
	for (;;) {
		if (tok != T_WORD)
			fail("expected a value");
		if (n == VALUES_MAX)
			fail("more than %d values", VALUES_MAX);
		strcpy(values[n++], word);
		next();
		if (tok != T_COMMA)
			break;
		next();
	}
	expect(T_RPAREN, ", or )");

	canon = open_memstream(&text, &size);
	if (!canon)
		fail("out of memory");
	fprintf(canon, "%s(", kind_names[kind]);
	for (i = 0; i < n; i++)
		fprintf(canon, "%s%s", i ? "," : "", values[i]);
	fputc(')', canon);
	if (fclose(canon))
		fail("out of memory");

	*kinds |= 1u << kind;
	bit = match_bit(text, &known);
	if (known)
		return bit;
	if (kind == K_DOMAIN)
		domain_matches |= bit;
	for (i = 0; i < n; i++)
		apply(kind, values[i], bit);
	return bit;
}

/* A rule is one line. Its text goes without the comment, and with one space
 * where there are more.
 */
static char *rule_text(void)
{
	char text[RULE_TEXT];
	const char *s;
	size_t n = 0;

	for (s = rule_from; *s && !strchr("#\n", *s) && n < sizeof(text) - 1;
	     s++) {
		if (!strchr(" \t\r", *s))
			text[n++] = *s;
		else if (text[n - 1] != ' ')
			text[n++] = ' ';
	}
	n -= text[n - 1] == ' ';
	text[n] = '\0';
	return copy(text);
}

static void add_rule(bool dns, __u64 match, __u8 out, char *text)
{
	struct rule *rules = dns ? into->dns : into->routes;
	int *n = dns ? &into->ndns : &into->nroutes;

	if (*n == RULE_MAX)
		fail("more than %d rules", RULE_MAX);
	if (!dns)
		into->route_text[*n] = text;
	rules[*n].match = match;
	rules[(*n)++].out = out;
}

/* What the clients send goes as it is, or it would come back to them: to their
 * servers, and the answers that they hand on.
 */
static void add_client_rule(void)
{
	bool known;
	__u64 bit;
	char *text;
	int out;

	for (out = 0; out < into->nouts &&
		      (into->outs[out].port || into->outs[out].oifname[0]);
	     out++)
		;
	if (out == into->nouts)
		fail("an outbound of type shadowsocks needs one of type direct, without oifname, besides");
	into->outs[out].used = true;
	bit = match_bit(copy("skuid(" CLIENT_USER ")"), &known);
	add_id(&into->uids, &into->nuids, into->client_uid, bit);
	if (asprintf(&text, "skuid(" CLIENT_USER ") -> %s",
		     into->outs[out].name) < 0)
		fail("out of memory");
	add_rule(false, bit, out, text);
}

/* The rules of domain() with must stand above those without, or one of them
 * would lose to a rule that it is meant to win against.
 */
static bool must(bool dns, unsigned int kinds)
{
	bool domain = kinds & 1u << K_DOMAIN, found = tok == T_LPAREN;

	if (found) {
		next();
		if (!is("must"))
			fail("expected must");
		if (dns || !domain)
			fail("must takes a rule of route with domain()");
		if (plain_line)
			fail("a domain() rule with must belongs above every one without, there is one in line %d",
			     plain_line);
		next();
		expect(T_RPAREN, ")");
	} else if (!dns && domain && !plain_line) {
		plain_line = rule_line;
	}
	end_line();
	return found;
}

static __u8 target(bool dns)
{
	__u8 out;
	int i;

	if (dns) {
		if (!is("hijack") && !is("pass") && !is("reject"))
			fail("a rule of dns ends in hijack, pass or reject");
		out = is("hijack") ? DNS_HIJACK :
		      is("reject") ? DNS_REJECT :
				     DNS_PASS;
		into->hijacks |= out == DNS_HIJACK;
	} else if (is("reject")) {
		out = OUT_REJECT;
	} else {
		if (tok != T_WORD)
			fail("expected an outbound or reject");
		i = find_out(word);
		if (i < 0)
			fail("unknown outbound '%s'", word);
		into->outs[i].used = true;
		out = i;
	}
	next();
	return out;
}

static void statements(bool dns, __u64 outer, unsigned int outer_kinds,
		       bool inside)
{
	unsigned int kinds;
	__u64 match;
	__u8 out;
	int h, g;

	while (!closed()) {
		rule_line = line;
		rule_from = from;
		if (final_seen)
			fail("final is the last line of route");
		if (is("final")) {
			if (dns)
				fail("final belongs to route");
			if (inside)
				fail("final stands outside the blocks");
			next();
			expect(T_ARROW, "->");
			out = target(false);
			must(false, 0);
			add_rule(false, 0, out, rule_text());
			final_seen = true;
			continue;
		}
		match = outer;
		kinds = outer_kinds;
		for (;;) {
			match |= condition(dns, &kinds);
			if (tok != T_AND)
				break;
			next();
		}
		if (!(~kinds & (1u << K_IIFNAME | 1u << K_INBOUND)))
			fail("iifname() cannot be specified with inbound()");
		if ((kinds & HOST_KINDS) && (kinds & DEVICE_KINDS)) {
			h = __builtin_ctz(kinds & HOST_KINDS);
			g = __builtin_ctz(kinds & DEVICE_KINDS);
			fail("%s() cannot be specified with %s()",
			     kind_names[h], kind_names[g]);
		}
		if ((kinds & 1u << K_UNIX) && (kinds & PACKET_KINDS))
			fail("unix() cannot be specified with %s()",
			     kind_names[__builtin_ctz(kinds & PACKET_KINDS)]);
		if (tok == T_ARROW) {
			next();
			if ((kinds & 1u << K_UNIX) && is("hijack"))
				fail("a rule with unix() ends in reject or pass");
			if (dns && !(kinds & 1u << K_UNIX) && is("reject"))
				fail("reject in dns takes unix(): a query is refused by route");
			out = target(dns);
			match = join_domains(match, must(dns, kinds));
			add_rule(dns, match, out, dns ? NULL : rule_text());
		} else if (tok == T_OPEN) {
			if (inside)
				fail("blocks cannot be nested more than one level");
			open_block();
			statements(dns, match, kinds, true);
			close_block();
		} else if (tok == T_WORD) {
			fail("conditions are joined with &&");
		} else {
			fail("expected -> or {");
		}
	}
}

static __u8 domain_class(__u64 bits)
{
	int i;

	for (i = 0; i < into->ndomain_classes; i++)
		if (into->domain_class[i] == bits)
			return i;
	if (i == 256)
		fail("too many combinations of domain sets");
	into->domain_class[into->ndomain_classes++] = bits;
	return i;
}

static void turn_round(char *s)
{
	size_t i, n = strlen(s);
	char c;

	for (i = 0; i < n / 2; i++) {
		c = s[i];
		s[i] = s[n - 1 - i];
		s[n - 1 - i] = c;
	}
}

static int by_name(const void *a, const void *b)
{
	const struct inline_name *x = a, *y = b;

	return strcmp(x->name, y->name);
}

static size_t in_common(const char *a, const char *b)
{
	size_t n = 0;

	while (a[n] && a[n] == b[n])
		n++;
	return n;
}

/* names: sorted, turned round; the same one may be there more than once */
static void pack_domains(const struct inline_name *names, size_t count,
			 size_t bytes)
{
	const char *before = "";
	size_t len = 0, same, i;
	__u64 bits;

	if (bytes > 0xffffffff)
		fail("too many domains");
	into->domains = malloc(bytes + 1);
	into->domain_index = calloc(count / DOMAIN_STEP + 1, sizeof(__u32));
	if (!into->domains || !into->domain_index)
		fail("out of memory");
	for (i = 0; i < count; i++) {
		bits = names[i].bits;
		while (i + 1 < count &&
		       !strcmp(names[i].name, names[i + 1].name))
			bits |= names[++i].bits;
		same = in_common(names[i].name, before);
		if (into->ndomains % DOMAIN_STEP == 0) {
			into->domain_index[into->ndomains / DOMAIN_STEP] = len;
			same = 0;
		}
		into->domains[len++] = domain_class(bits);
		into->domains[len++] = same;
		strcpy(into->domains + len, names[i].name + same);
		len += strlen(names[i].name + same) + 1;
		before = names[i].name;
		into->ndomains++;
	}
	into->domains = realloc(into->domains, len + 1);
	if (!into->domains)
		fail("out of memory");
}

static void build_domains(void)
{
	size_t count = ninline_names, bytes = 0, i, off;
	struct inline_name *names;
	struct set *set;

	for (set = sets; set < sets + nsets; set++)
		for (off = 0; set->domain && off < set->names_len;
		     off += strlen(set->names + off) + 1)
			count++;
	names = calloc(count ? count : 1, sizeof(*names));
	if (!names)
		fail("out of memory");
	for (i = 0; i < ninline_names; i++)
		names[i] = inline_names[i];
	for (set = sets; set < sets + nsets; set++)
		for (off = 0; set->domain && off < set->names_len;
		     off += strlen(set->names + off) + 1)
			names[i++] = (struct inline_name){ set->names + off,
							   set->bits };
	for (i = 0; i < count; i++) {
		turn_round(names[i].name);
		bytes += strlen(names[i].name) + 3;
	}
	qsort(names, count, sizeof(*names), by_name);
	pack_domains(names, count, bytes);
	free(names);
	for (i = 0; i < ninline_names; i++)
		free(inline_names[i].name);
	for (set = sets; set < sets + nsets; set++)
		free(set->names);
	free(inline_names);
}

/* the conditions that name this domain itself, which is turned round */
static __u64 bits_of_domain(const struct conf *c, const char *name)
{
	size_t low = 0, high = (c->ndomains - 1) / DOMAIN_STEP + 1, mid, i;
	const char *entry;
	char whole[WORD_MAX];
	int order;

	while (high - low > 1) {
		mid = (low + high) / 2;
		if (strcmp(c->domains + c->domain_index[mid] + 2, name) > 0)
			high = mid;
		else
			low = mid;
	}
	entry = c->domains + c->domain_index[low];
	for (i = low * DOMAIN_STEP;
	     i < c->ndomains && i < (low + 1) * DOMAIN_STEP; i++) {
		strcpy(whole + (__u8)entry[1], entry + 2);
		order = strcmp(whole, name);
		if (!order)
			return c->domain_class[(__u8)entry[0]];
		if (order > 0)
			break;
		entry += strlen(entry + 2) + 3;
	}
	return 0;
}

/* every condition that names the domain or one it lies under */
__u64 conf_domain_bits(const struct conf *c, const char *name)
{
	__u64 bits = 0, met;
	char turned[WORD_MAX];
	size_t i;

	if (!c->ndomains || strlen(name) >= sizeof(turned))
		return 0;
	strcpy(turned, name);
	turn_round(turned);
	for (i = strlen(turned); i; i--) {
		if (turned[i] && turned[i] != '.')
			continue;
		turned[i] = '\0';
		bits |= bits_of_domain(c, turned);
	}
	for (i = 0, met = bits; i < (size_t)c->njoined; i++) {
		if ((met & c->joined[i].need) == c->joined[i].need)
			bits |= c->joined[i].bit;
	}
	return bits;
}

/* Which of these values the file gives a key of global, or -1, read without
 * judging the rest of it: a file with a mistake further down still says what to
 * do while nothing can be loaded, and how much of that to log.
 */
static int value_ahead(const char *file, const char *key,
		       const char *const *values)
{
	FILE *f = fopen(file, "r");
	char text[512], spaced[3 * sizeof(text)], *w[4], *s, *d, *save;
	bool inside = false, cut = false, tail;
	int depth = 0, found = -1, n, i;

	if (!f)
		return -1;
	while (found < 0 && fgets(text, sizeof(text), f)) {
		/* the end of a long line, a comment, is no line of its own */
		tail = cut;
		cut = !strchr(text, '\n');
		if (tail)
			continue;
		text[strcspn(text, "#")] = '\0';
		for (s = text, d = spaced; *s; s++) {
			if (strchr("={}", *s)) {
				*d++ = ' ';
				*d++ = *s;
				*d++ = ' ';
			} else {
				*d++ = *s;
			}
		}
		*d = '\0';
		for (n = 0, s = strtok_r(spaced, " \t\r\n", &save); s && n < 4;
		     s = strtok_r(NULL, " \t\r\n", &save))
			w[n++] = s;
		if (!inside) {
			inside = n == 2 && !strcmp(w[0], "global") &&
				 !strcmp(w[1], "{");
			depth = inside;
			continue;
		}
		if (depth == 1 && n == 3 && !strcmp(w[0], key) &&
		    !strcmp(w[1], "="))
			for (i = 0; values[i]; i++)
				if (!strcmp(w[2], values[i]))
					found = i;
		for (s = text; *s; s++)
			depth += (*s == '{') - (*s == '}');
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
	struct net_bits *net;
	struct set *set;
	bool alone = false;
	size_t i;
	int o;

	if (!(seen & 1u << S_OUTBOUND))
		fail("missing section outbound");
	if (!(seen & 1u << S_ROUTE))
		fail("missing section route");
	if (into->dns_cache && !into->hijacks) {
		line = cache_line;
		fail("dns-cache keeps the answers of hijacked queries: no rule of dns hijacks");
	}
	for (o = 0; o < into->nouts; o++) {
		if (!into->outs[o].used)
			fail("outbound %s is not used", into->outs[o].name);
		alone |= into->outs[o].oifname[0];
	}
	if (into->rule_priority && !into->rule_table && !alone) {
		line = rule_line;
		fail("missing table in rule");
	}
	for (set = sets; set < sets + nsets; set++) {
		if (!set->used)
			fail("%s %s is not used",
			     set->domain ? "domain" : "ipset", set->name);
		if (set->domain)
			continue;
		for (i = 0; i < set->nnets; i++) {
			net = push(into->nets, into->nnets);
			net->net = set->nets[i];
			net->bits = set->bits;
		}
		free(set->nets);
	}
	build_domains();
	free(sets);
	plain_line = 0;
	domain_matches = 0;
	while (nmatches)
		free(matches[--nmatches]);
}

static int find_section(void)
{
	int section;

	for (section = 0; section < S_COUNT && !is(section_names[section]);
	     section++)
		;
	return section;
}

/* which sections the file has, each once and in their order */
static unsigned int scan_sections(void)
{
	unsigned int seen = 0;
	int section, last = -1, depth = 0;

	for (next(); tok != T_END; next()) {
		if (tok == T_OPEN) {
			depth++;
		} else if (tok == T_CLOSE) {
			if (!depth--)
				fail("} without {");
		} else if (tok == T_WORD && !depth) {
			section = find_section();
			if (section == S_COUNT)
				fail("unknown section '%s', expected global, inbound, outbound, set, dns, route",
				     word);
			if (seen & 1u << section)
				fail("duplicate section %s", word);
			if (section < last)
				fail("section %s belongs before %s", word,
				     section_names[last]);
			seen |= 1u << section;
			last = section;
		}
	}
	return seen;
}

/* An address and a port, with the brackets that IPv6 needs. */
#define ADDRESS_TEXT (INET6_ADDRSTRLEN + 8)

static void address_text(char *text, const struct ip *ip, __u16 port)
{
	char s[INET6_ADDRSTRLEN];

	snprintf(text, ADDRESS_TEXT, is_v4(ip) ? "%s:%u" : "[%s]:%u",
		 ip_text(s, ip), port);
}

static void log_summary(void)
{
	char resolvers[DNS_MAX * (ADDRESS_TEXT + 2) + 1], text[ADDRESS_TEXT];
	char at[LISTEN_MAX * (ADDRESS_TEXT + 2) + 1];
	const struct conf_in *in;
	const struct conf_out *o;
	size_t n;
	int i;

	for (in = into->ins; in < into->ins + into->nins; in++) {
		if (!in->naddrs)
			snprintf(at, sizeof(at), "port %u", in->port);
		for (i = 0, n = 0; i < in->naddrs; i++) {
			address_text(text, &in->addrs[i], in->port);
			n += snprintf(at + n, sizeof(at) - n, "%s%s",
				      i ? ", " : "", text);
		}
		pr_info("inbound %s: shadowsocks, %s", in->name.s, at);
	}
	for (o = into->outs; o < into->outs + into->nouts; o++) {
		resolvers[0] = '\0';
		for (i = 0, n = 0; i < o->ndns; i++) {
			address_text(text, &o->dns[i].ip,
				     ntohs(o->dns[i].port));
			n += snprintf(resolvers + n, sizeof(resolvers) - n,
				      "%s%s", i ? ", " : "", text);
		}
		if (o->port)
			outbound_log(LOG_INFO, o->name,
				     "%s, port %u, resolvers: %s",
				     o->tproxy ? "tproxy" : "shadowsocks",
				     o->port, n ? resolvers : "none");
		else if (o->oifname[0])
			outbound_log(
				LOG_INFO, o->name,
				"direct, oifname %s, mark %#x, table %u, resolvers: %s",
				o->oifname, o->mark, o->table,
				n ? resolvers : "none");
		else
			outbound_log(LOG_INFO, o->name, "direct, resolvers: %s",
				     n ? resolvers : "none");
	}
	pr_info("%s: %d outbounds, %d route rules, %d dns rules, %zu prefixes, %zu domains",
		path, into->nouts, into->nroutes, into->ndns, into->nnets,
		into->ndomains);
}

void conf_read(const char *file, struct conf *c)
{
	unsigned int seen;
	char *text = NULL;
	size_t size = 0, i;
	ssize_t n = -1;
	FILE *f;

	memset(c, 0, sizeof(*c));
	c->log_level = LOG_INFO;
	into = c;
	path = file;
	line = 1;
	f = fopen(file, "r");
	if (f)
		n = getdelim(&text, &size, '\0', f);
	if (!f || (n < 0 && ferror(f)))
		die("%s: %s", file, strerror(errno));
	if (n < 0) {
		free(text);
		text = copy("");
		n = 0;
	}
	fclose(f);
	if (n && !text[n - 1]) {
		for (i = 0; text[i]; i++)
			line += text[i] == '\n';
		fail("unexpected zero byte");
	}
	into->digest = 0xcbf29ce484222325;
	note_text(text, n);
	at = text;
	next_line = 1;
	seen = scan_sections();
	at = text;
	next_line = 1;
	next();
	while (tok == T_NEWLINE)
		next();
	while (tok != T_END) {
		if (tok != T_WORD)
			fail("expected a section");
		switch (find_section()) {
		case S_GLOBAL:
			next();
			open_block();
			parse_global();
			break;
		case S_INBOUND:
			next();
			open_block();
			parse_inbounds();
			break;
		case S_OUTBOUND:
			next();
			open_block();
			parse_outbounds();
			break;
		case S_SET:
			next();
			open_block();
			parse_sets();
			break;
		case S_DNS:
			next();
			open_block();
			statements(true, 0, 0, false);
			close_block();
			break;
		case S_ROUTE:
			next();
			open_block();
			if (into->client_uid)
				add_client_rule();
			statements(false, 0, 0, false);
			if (!final_seen)
				fail("missing final in route");
			final_seen = false;
			close_block();
			break;
		}
	}
	finish(seen);
	free(text);
	log_summary();
}
