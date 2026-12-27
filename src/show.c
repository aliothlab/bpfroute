// SPDX-License-Identifier: GPL-2.0-or-later
/* The commands that ask what the kernel holds, beside the running daemon. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <bpf/bpf.h>
#include "daemon.h"
#include "entry.h"
#include "publish.h"
#include "records.h"
#include "state.h"
#include "stats.h"

int pin_open(const char *name)
{
	char path[64];
	int fd;

	if (access(PIN_DIR, F_OK)) {
		if (errno == ENOENT)
			die("bpfroute is not running");
		die(PIN_DIR ": %s%s", strerror(errno),
		    geteuid() ? " (you must be root)" : "");
	}
	snprintf(path, sizeof(path), PIN_DIR "/%s", name);
	fd = bpf_obj_get(path);
	if (fd < 0)
		die("%s: %s", path, strerror(errno));
	return fd;
}

/* From here on nothing counts that was recorded or that the relay kept. */
void show_flush(void)
{
	int fd = pin_open("flushes");
	__u32 zero = 0, n;

	if (bpf_map_lookup_elem(fd, &zero, &n) ||
	    bpf_map_update_elem(fd, &zero, &(__u32){ n + 1 }, BPF_ANY))
		die("map flushes: %s", strerror(errno));
}

/* what each counts, in full, is in doc/stat.md */
static const struct {
	const char *name, *what;
} stats[STAT_MAX] = {
	[STAT_INSERT_FAILED] = { "insert_failed",
				 "entries a full table did not take" },
	[STAT_NO_STORAGE] = { "no_storage",
			      "sockets left without storage of their own" },
	[STAT_NO_FLOW] = { "no_flow", "packets of a connection not known" },
	[STAT_RP_FILTER] = { "rp_filter",
			     "packets from an address not routed that way" },
	[STAT_MALFORMED] = { "malformed", "packets that cannot be parsed" },
	[STAT_FRAG_NO_FIRST] = { "frag_no_first",
				 "fragments without their first" },
	[STAT_NO_PROXY] = { "no_proxy",
			    "connections and datagrams without a proxy" },
	[STAT_NO_RULE] = { "no_rule",
			   "datagrams the routing rule did not bring back" },
	[STAT_OIF_DOWN] = { "oif_down",
			    "connections by an interface that is not up" },
	[STAT_OIF_WRONG] = { "oif_wrong",
			     "packets on their way to another interface" },
	[STAT_QUERY_DROPPED] = { "query_dropped",
				 "DNS queries that could not be redirected" },
	[STAT_BIND_LOST] = { "bind_lost",
			     "new listeners the daemon was not told of" },
	[STAT_EVENT_LOST] = { "event_lost",
			      "connection events the monitor did not get" },
	[STAT_ANSWER_LOST] = { "answer_lost",
			       "DNS answers the monitor did not get" },
	[STAT_RELAY_UNKNOWN] = { "relay_unknown",
				 "DNS queries from a client not known" },
	[STAT_RELAY_BUSY] = { "relay_busy",
			      "DNS queries over the limit of pending ones" },
	[STAT_RELAY_FAILED] = { "relay_failed",
				"DNS queries that did not reach a resolver" },
	[STAT_RELAY_TIMEOUT] = { "relay_timeout",
				 "DNS queries no resolver answered in time" },
	[STAT_DOMAIN_CONFLICT] = { "domain_conflict",
				   "answers with an address of another domain" },
};

void show_stat(void)
{
	int fd = pin_open("stats"), relay_fd = pin_open("relay_stats");

	for (__u32 i = 0; i < STAT_MAX; i++)
		printf("%-15s %10llu  %s\n", stats[i].name,
		       stats_read(fd, relay_fd, i), stats[i].what);
}

static bool is_current(__u8 out, __u32 gen)
{
	static int outbounds = -1;
	struct outbound o = {};
	__u32 i = out;

	if (out >= OUT_MAX)
		return true;
	if (outbounds < 0)
		outbounds = pin_open("config/outbounds");
	return !bpf_map_lookup_elem(outbounds, &i, &o) && o.gen == gen;
}

static const char *out_name(int names, __u8 out)
{
	static char name[OUT_NAME + 1];
	__u32 i = out;

	if (out == OUT_REJECT)
		return "reject";
	if (out == OUT_LOCAL)
		return "local";
	if (bpf_map_lookup_elem(names, &i, name) || !*name)
		return "?";
	return name;
}

#define CELLS 5

/* Lines of cells, to be printed with every column as wide as it has to be. The
 * tables come in no order, so it is by the text of the cells.
 */
struct lines {
	char *(*cells)[CELLS];
	size_t n;
};

static char **lines_add(struct lines *l)
{
	if (!(l->n & (l->n - 1))) {
		l->cells = reallocarray(l->cells, l->n ? 2 * l->n : 1,
					sizeof(*l->cells));
		if (!l->cells)
			die("out of memory");
	}
	memset(l->cells[l->n], 0, sizeof(*l->cells));
	return l->cells[l->n++];
}

static void __attribute__((format(printf, 2, 3))) cell(char **at,
						       const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	if (vasprintf(at, fmt, ap) < 0)
		die("out of memory");
	va_end(ap);
}

static int by_cells(const void *a, const void *b)
{
	char *const *x = a, *const *y = b;
	int i, order = 0;

	for (i = 0; i < CELLS && x[i] && y[i] && !order; i++)
		order = strverscmp(x[i], y[i]);
	return order;
}

static void lines_sort(struct lines *l)
{
	if (l->n)
		qsort(l->cells, l->n, sizeof(*l->cells), by_cells);
}

static void lines_free(struct lines *l)
{
	size_t i;
	int c;

	for (i = 0; i < l->n; i++)
		for (c = 0; c < CELLS; c++)
			free(l->cells[i][c]);
	free(l->cells);
	*l = (struct lines){};
}

/* A table may show the same entry twice while it changes. */
static bool is_repeated(const struct lines *l, size_t i)
{
	int c;

	for (c = 0; i && c < CELLS && l->cells[i][c]; c++)
		if (!l->cells[i - 1][c] ||
		    strcmp(l->cells[i][c], l->cells[i - 1][c]))
			return false;
	return i;
}

static void lines_print(const struct lines *l, const char *title, int indent)
{
	int width[CELLS] = {}, gap, c;
	size_t i;

	if (l->n)
		printf("%*s%s\n", indent, "", title);
	for (i = 0; i < l->n; i++)
		for (c = 0; c < CELLS && l->cells[i][c]; c++)
			if (width[c] < (int)strlen(l->cells[i][c]))
				width[c] = strlen(l->cells[i][c]);
	for (i = 0; i < l->n; i++) {
		if (is_repeated(l, i))
			continue;
		gap = indent + 2;
		for (c = 0; c < CELLS && l->cells[i][c]; c++) {
			printf("%*s%s", gap, "", l->cells[i][c]);
			gap = width[c] - (int)strlen(l->cells[i][c]) + 2;
		}
		putchar('\n');
	}
}

static char **add_connection(struct lines *l, __u8 proto, const char *from,
			     const struct ip *ip, __be16 port, __be16 to,
			     const char *out)
{
	char **at = lines_add(l);

	cell(&at[0], "%s", proto == IPPROTO_TCP ? "tcp" : "udp");
	cell(&at[1], "%s", from);
	cell(&at[2], is_v4(ip) ? "%s:%u -> %u" : "[%s]:%u -> %u", ip_str(ip),
	     ntohs(port), ntohs(to));
	cell(&at[3], "%s", out);
	return at;
}

struct search {
	struct lines *lines;
	const struct ip *dst;
	int names;
	int diag;
	__u32 now;
};

static void each_flow(void *ctx, const void *k, const void *value)
{
	const struct flow_key *key = k;
	const struct flow *f = value;
	__u32 bits = NOTED_BITS(f->noted.state);
	struct search *s = ctx;
	char dev[IF_NAMESIZE];
	int idle = (int)(s->now - NOTED_SEEN(f->noted.state));

	if (memcmp(&key->daddr, s->dst, sizeof(*s->dst)) ||
	    f->kind != FLOW_DECIDED || !is_current(f->out, f->gen) ||
	    (bits & FLOW_OVER) == FLOW_OVER ||
	    bits & (NOTED_GONE | FLOW_SILENT) ||
	    (key->proto == IPPROTO_UDP && idle > UDP_IDLE) ||
	    (key->ifindex && !if_indextoname(key->ifindex, dev)))
		return;
	cell(&add_connection(s->lines, key->proto, key->ifindex ? dev : "host",
			     &key->saddr, key->sport, key->dport,
			     out_name(s->names, f->out))[4],
	     "idle %d s", idle > 0 ? idle : 0);
}

static void
read_all(const char *map, size_t key_size, size_t value_size,
	 void (*each)(void *ctx, const void *key, const void *value), void *ctx)
{
	int fd = pin_open(map);

	if (!entries_each(fd, key_size, value_size, each, ctx))
		die("map %s: %s", map, strerror(errno));
	close(fd);
}

/* Whether the connection from this address and port to a proxy on the
 * loopback address is still there. One that both ends have closed lingers
 * for a minute, and the kernel still finds it.
 */
static bool connected(int diag, const struct redirect_key *key)
{
	struct {
		struct nlmsghdr nh;
		struct inet_diag_req_v2 req;
	} msg = {
		.nh = { .nlmsg_len = sizeof(msg),
			.nlmsg_type = SOCK_DIAG_BY_FAMILY,
			.nlmsg_flags = NLM_F_REQUEST },
		.req = { .sdiag_family = AF_INET6,
			 .sdiag_protocol = IPPROTO_TCP,
			 .idiag_states = ~0U,
			 .id = { .idiag_sport = key->port,
				 .idiag_dport = htons(key->proxy_port),
				 .idiag_cookie = { INET_DIAG_NOCOOKIE,
						   INET_DIAG_NOCOOKIE } } },
	};
	struct {
		struct nlmsghdr nh;
		struct inet_diag_msg msg;
		char rest[512];
	} answer;

	if (is_v4(&key->ip)) {
		msg.req.sdiag_family = AF_INET;
		msg.req.id.idiag_src[0] = key->ip.a[3];
		msg.req.id.idiag_dst[0] = htonl(INADDR_LOOPBACK);
	} else {
		memcpy(msg.req.id.idiag_src, key->ip.a, sizeof(key->ip.a));
		msg.req.id.idiag_dst[3] = htonl(1);
	}
	if (send(diag, &msg, sizeof(msg), 0) < 0 ||
	    recv(diag, &answer, sizeof(answer), 0) < (ssize_t)sizeof(answer.nh))
		die("sock_diag: %s", strerror(errno));
	return answer.nh.nlmsg_type == SOCK_DIAG_BY_FAMILY &&
	       answer.nh.nlmsg_len >= NLMSG_LENGTH(sizeof(answer.msg)) &&
	       answer.msg.idiag_timer != IDIAG_TIMER_TIMEWAIT;
}

static void each_client(void *ctx, const void *k, const void *value)
{
	const struct redirect_key *key = k;
	const struct redirect *c = value;
	struct search *s = ctx;

	if (c->out < OUT_MAX && is_current(c->out, c->gen) &&
	    !memcmp(&c->to.ip, s->dst, sizeof(*s->dst)) &&
	    connected(s->diag, key))
		add_connection(s->lines, IPPROTO_TCP, "host", &key->ip,
			       key->port, c->to.port,
			       out_name(s->names, c->out));
}

static void find_connections(struct lines *l, int names, const struct ip *dst)
{
	struct search s = { .lines = l, .dst = dst, .names = names };
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	s.now = ts.tv_sec;
	s.diag = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC,
			NETLINK_SOCK_DIAG);
	if (s.diag < 0)
		die("sock_diag: %s", strerror(errno));
	read_all("tcp_redirects", sizeof(struct redirect_key),
		 sizeof(struct redirect), each_client, &s);
	read_all("host_flows", sizeof(struct flow_key), sizeof(struct flow),
		 each_flow, &s);
	read_all("lan_flows", sizeof(struct flow_key), sizeof(struct flow),
		 each_flow, &s);
	close(s.diag);
}

static void add_name(struct lines *l, const struct domain_key *key,
		     const struct asked *a, bool must)
{
	char **at = lines_add(l);

	cell(&at[0], "%s%s", a->name, must ? " (must)" : "");
	cell(&at[1], "%s",
	     key->kind == ASKED_BY_LAN ? device_str(key->who) :
					 a->program.proc);
}

/* A name takes one line, whoever asked for it. A program that did in several
 * units is one.
 */
static void show_names(struct lines *found, int indent)
{
	struct lines l = {};
	char **at = NULL, *before = NULL, *who, *others;
	size_t i;

	lines_sort(found);
	for (i = 0; i < found->n; i++) {
		who = found->cells[i][1];
		if (!at || strcmp(at[0], found->cells[i][0])) {
			at = lines_add(&l);
			cell(&at[0], "%s", found->cells[i][0]);
			cell(&at[1], "asked by %s", who);
		} else if (strcmp(before, who)) {
			others = at[1];
			cell(&at[1], "%s, %s", others, who);
			free(others);
		}
		before = who;
	}
	lines_print(&l, "names", indent);
	lines_free(&l);
}

struct names {
	struct lines *lines;
	const struct ip *dst;
	struct record_maps maps;
	__u32 flushed;
};

/* The names that the address stands for, to a program or a LAN host: those with
 * must, and the last one if it is not one of them. The value that came with the
 * key was not read under its lock.
 */
static void each_domain(void *ctx, const void *k, const void *value)
{
	const struct domain_key *key = k;
	struct known_domain known;
	struct names *n = ctx;
	bool shown = false;
	struct asked a;
	__u32 at;

	(void)value;
	if (key->kind == ASKED_BY_PROCESS ||
	    memcmp(&key->ip, n->dst, sizeof(*n->dst)) ||
	    !published(n->maps.domains, key, &known) ||
	    known.flushed != n->flushed)
		return;
	for (at = known.must; at && record_read(&n->maps, key, at - 1, &a);
	     at = a.next) {
		add_name(n->lines, key, &a, true);
		shown |= at - 1 == known.last;
	}
	if (!shown && record_read(&n->maps, key, known.last, &a))
		add_name(n->lines, key, &a, false);
}

static void find_names(struct lines *l, const struct ip *dst)
{
	struct names n = { .lines = l,
			   .dst = dst,
			   .maps = { .domains = pin_open("config/domains"),
				     .records = pin_open("records"),
				     .strings = pin_open("strings") } };
	int flushes = pin_open("flushes");
	__u32 zero = 0;

	if (bpf_map_lookup_elem(flushes, &zero, &n.flushed))
		die("map flushes: %s", strerror(errno));
	read_all("config/domains", sizeof(struct domain_key),
		 sizeof(PUBLISHED(struct known_domain)), each_domain, &n);
	close(flushes);
	close(n.maps.domains);
	close(n.maps.records);
	close(n.maps.strings);
}

/* The outbound of a connection to the address from somebody that no condition
 * names and to whom it stands for a domain with these conditions, and what is
 * known of the address now.
 */
static void route_address(const struct ip *dst, __u64 bits, int indent)
{
	static int prog = -1, names;
	struct route_query query = { .bits = bits, .to.ip = *dst };
	LIBBPF_OPTS(bpf_test_run_opts, run, .data_in = &query,
		    .data_size_in = sizeof(query));
	struct lines asked = {}, connections = {};

	if (prog < 0) {
		prog = pin_open("config/route");
		names = pin_open("config/outbound_names");
	}
	if (bpf_prog_test_run_opts(prog, &run))
		die("route: %s", strerror(errno));
	printf("%*s%s -> %s\n", indent, "", ip_str(dst),
	       out_name(names, run.retval));
	find_names(&asked, dst);
	show_names(&asked, indent + 2);
	lines_free(&asked);
	find_connections(&connections, names, dst);
	lines_sort(&connections);
	lines_print(&connections, "connections", indent + 2);
	lines_free(&connections);
}

/* The configuration that the daemon runs. Its conditions have numbers that only
 * the same text gives again.
 */
static void read_conf(void)
{
	struct state state;

	close(pin_open("config/route"));
	state = state_read();
	if (state.abi != ABI)
		die("the bpfroute that runs is of another version, restart it");
	conf_read(state.config, &conf);
	if (conf.digest != state.digest)
		die("%s or a list it names has changed, restart bpfroute first",
		    state.config);
}

/* Who answers a query for the name from a process that no condition names, and
 * the addresses the name has now.
 */
static void route_name(const char *name)
{
	struct addrinfo hints = { .ai_socktype = SOCK_STREAM }, *found, *ai;
	const struct conf_out *o;
	struct ip ip, seen[16];
	const char *why;
	int i, error, nseen = 0;
	__u64 bits;

	if (!conf.nouts)
		read_conf();
	bits = conf_domain_bits(&conf, name);
	for (i = 0; (bits & conf.routes[i].match) != conf.routes[i].match; i++)
		;
	o = conf.routes[i].out < conf.nouts ? &conf.outs[conf.routes[i].out] :
					      NULL;
	printf("%s -> %s\n  dns  ", name, o ? o->name : "reject");
	if (!o || !o->ndns) {
		printf("refused\n");
		return;
	}
	for (i = 0; i < o->ndns; i++)
		printf("%s%s", i ? ", " : "", ip_str(&o->dns[i].ip));
	putchar('\n');
	error = getaddrinfo(name, NULL, &hints, &found);
	if (error) {
		why = error == EAI_SYSTEM ? strerror(errno) :
					    gai_strerror(error);
		printf("  no address: %s\n", why);
		return;
	}
	for (ai = found; ai; ai = ai->ai_next) {
		if (ai->ai_family == AF_INET) {
			ip = (struct ip){ .a[2] = MAPPED };
			ip.a[3] = ((struct sockaddr_in *)ai->ai_addr)
					  ->sin_addr.s_addr;
		} else if (ai->ai_family == AF_INET6) {
			memcpy(&ip,
			       &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr,
			       sizeof(ip));
		} else {
			continue;
		}
		for (i = 0; i < nseen && memcmp(&seen[i], &ip, sizeof(ip)); i++)
			;
		if (i < nseen || nseen == 16)
			continue;
		seen[nseen++] = ip;
		putchar('\n');
		route_address(&ip, bits, 2);
	}
	freeaddrinfo(found);
}

/* an address, a name, or a URL that holds one */
void show_route(char *arg)
{
	char *host = strstr(arg, "://"), *end, *c;
	struct ip ip;

	host = host ? host + 3 : arg;
	end = host + strcspn(host, "/?#");
	*end = '\0';
	c = strrchr(host, '@');
	host = c ? c + 1 : host;
	if (*host == '[') {
		host++;
		host[strcspn(host, "]")] = '\0';
	} else if (strchr(host, ':') == strrchr(host, ':')) {
		host[strcspn(host, ":")] = '\0';
	}
	if (conf_parse_ip(host, &ip)) {
		route_address(&ip, 0, 0);
		return;
	}
	for (c = host; *c; c++) {
		if (*c >= 'A' && *c <= 'Z')
			*c += 'a' - 'A';
		if (!strchr("abcdefghijklmnopqrstuvwxyz0123456789-_.", *c))
			die("%s: neither an address nor a name", host);
	}
	if (!*host || c[-1] == '.')
		die("%s: neither an address nor a name", arg);
	route_name(host);
}
