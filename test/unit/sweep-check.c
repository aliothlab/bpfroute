// SPDX-License-Identifier: GPL-2.0-or-later
/* sweep-check: which entries are removed from a table, after what time, and
 * which are evicted when it is full. Uses tables in memory in place of the BPF
 * maps and runs without privileges.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#define pr_fmt(...) "sweep: " __VA_ARGS__
#include "../../src/lib/compiler.h"
#include "../../src/lib/log.h"
#include "../../src/lib/loop.h"
#include "../../src/conntrack.h"
#include "../../src/entry.h"
#include "../../src/nl.h"

#define NOW 1000000
#define LOCAL 7
#define REMOTE 8

static struct {
	union {
		struct flow_key key;
		__u8 bytes[NOTED_KEY];
	};
	struct flow flow;
	bool gone;
	bool forgotten;
	bool closed;
} rows[NOTED_MAX];
static int nentries;
/* the table that contains the entries, all others are empty */
static __u32 filled;
static int failed;

enum { TABLES, SILENCE, OUTBOUNDS, ADDRS, LAN };

/* outbounds: direct, a proxy, one with its own interface */
enum { DIRECT, PROXY, WG };
static const struct outbound outs[] = {
	[DIRECT] = { .gen = 1 },
	[PROXY] = { .gen = 1, .port = 3000 },
	[WG] = { .gen = 1, .mark = 5 },
};

/* interface in lan */
#define WLAN 3

static int fake_get(const char *path)
{
	return strstr(path, "/silence")	  ? SILENCE :
	       strstr(path, "/outbounds") ? OUTBOUNDS :
					    TABLES;
}

static int fake_close(int fd)
{
	(void)fd;
	return 0;
}

static __u32 asked;
static bool reading;

/* Addresses of this host start with LOCAL. Not inlined, because the size of value
 * depends on fd, which the compiler does not know.
 */
static noinline int fake_lookup(int fd, const void *key, void *value)
{
	const __u32 *index = key;

	switch (fd) {
	case OUTBOUNDS:
		if (*index >= ARRAY_SIZE(outs))
			return -1;
		memcpy(value, &outs[*index], sizeof(outs[0]));
		return 0;
	case LAN:
		return *index == WLAN ? 0 : -1;
	case ADDRS:
		return *(const __be32 *)key == htonl(LOCAL) ? 0 : -1;
	default:
		abort();
	}
}

int nl_close_socket(int family, int protocol, const struct inet_diag_sockid *id)
{
	int i = ntohl(id->idiag_dst[1]);

	if (family != AF_INET6 || protocol != 6 ||
	    id->idiag_src[0] != htonl(REMOTE))
		abort();
	rows[i].closed = true;
	return 0;
}

void conntrack_forget(const struct flow_key *key)
{
	int i = ntohl(key->saddr.a[1]);

	if (reading || filled != NOTED_LAN_FLOWS || rows[i].forgotten)
		abort();
	rows[i].forgotten = true;
}

/* number of checks per entry and of probes per neighbour. Entries with an odd
 * number do not need a probe.
 */
static int judged[NOTED_MAX];
static int neighbours[NOTED_MAX];

static int fake_silence(struct bpf_test_run_opts *opts)
{
	struct silence_query *query = opts->data_out;
	__u32 n = opts->data_size_in / sizeof(*query), k;
	int i;

	if (!n || n > SILENCE_MAX || reading ||
	    opts->data_size_out != opts->data_size_in)
		abort();
	for (k = 0; k < n; k++) {
		i = ntohl(query[k].key.saddr.a[1]);
		if (filled != NOTED_LAN_FLOWS || rows[i].gone ||
		    rows[i].flow.noted.state != query[k].state)
			abort();
		judged[i]++;
		memset(&query[k], 0xff, sizeof(query[k]));
		query[k].via = (struct neighbour){
			.ifindex = i & 1 ? 0 : 1,
			.ip.a[0] = htonl(rows[i].flow.noted.source),
		};
	}
	opts->retval = n;
	return 0;
}

void nl_ask_neighbour(const struct neighbour *who)
{
	neighbours[ntohl(who->ip.a[0])]++;
}

static int fake_run(int fd, struct bpf_test_run_opts *opts)
{
	const struct expire_query *query = opts->data_in;
	__u32 n = opts->data_size_in / sizeof(*query);
	int i;

	if (fd == SILENCE)
		return fake_silence(opts);
	if (!n || n > EXPIRE_MAX || reading)
		abort();
	opts->retval = n;
	for (; n; n--, query++) {
		i = ntohl(((const struct flow_key *)query->key)->saddr.a[1]);
		if (query->table != filled || rows[i].gone ||
		    rows[i].flow.noted.state != query->state)
			abort();
		rows[i].gone = true;
	}
	return 0;
}

bool entries_each(int fd, size_t key_size, size_t value_size,
		  void (*each)(void *ctx, const void *key, const void *value),
		  void *ctx)
{
	__u32 which = *(const __u32 *)ctx;
	int i;

	(void)fd;
	asked |= 1u << which;
	if (which != filled)
		return true;
	if (key_size > sizeof(rows->bytes) || value_size < sizeof(struct noted))
		abort();
	reading = true;
	for (i = 0; i < nentries; i++)
		if (!rows[i].gone)
			each(ctx, rows[i].bytes, &rows[i].flow);
	reading = false;
	return true;
}

int64_t loop_now(void)
{
	return NOW * 1000;
}

void timers_add(struct timers *q)
{
	(void)q;
}

void timer_set(struct timers *q, struct timer *t)
{
	(void)q;
	(void)t;
}

void log_die(const char *fmt, ...)
{
	(void)fmt;
	exit(1);
}

void log_line(int level, const char *fmt, ...)
{
	(void)level;
	(void)fmt;
}

bool log_ratelimited(struct ratelimit *limit, int level, const char *fmt, ...)
{
	(void)limit;
	(void)level;
	(void)fmt;
	return true;
}

#define bpf_obj_get fake_get
#define close fake_close
#define bpf_map_lookup_elem fake_lookup
#define bpf_prog_test_run_opts fake_run
#include "../../src/sweep.c"

static void check(const char *what, bool ok)
{
	if (!ok) {
		failed++;
		printf("# FAIL %s\n", what);
	}
}

static void report(const char *what)
{
	static int before;

	printf("%s %s\n", failed > before ? "not ok" : "ok", what);
	before = failed;
}

static void begin(__u32 which)
{
	memset(rows, 0, nentries * sizeof(rows[0]));
	memset(judged, 0, sizeof(judged));
	memset(neighbours, 0, sizeof(neighbours));
	nentries = 0;
	filled = which;
}

static int add(__u64 source, __u32 idle, __u8 proto, __u32 bits)
{
	int i = nentries++;

	rows[i].key.saddr.a[0] = htonl(LOCAL);
	rows[i].key.saddr.a[1] = htonl(i);
	rows[i].key.daddr.a[0] = htonl(REMOTE);
	rows[i].key.proto = proto;
	rows[i].key.ifindex = WLAN;
	rows[i].flow.gen = 1;
	rows[i].flow.noted.source = source;
	rows[i].flow.noted.state = NOTED_STATE(bits, NOW - idle);
	return i;
}

/* number of remaining entries of this source */
static int left_of(__u64 source)
{
	int i, n = 0;

	for (i = 0; i < nentries; i++)
		n += !rows[i].gone && rows[i].flow.noted.source == source;
	return n;
}

static void test_lifetimes(void)
{
	static const struct {
		const char *what;
		__u32 table;
		__u8 proto;
		__u32 bits;
		__u32 idle;
	} t[] = {
		{ "a datagram of this host", NOTED_HOST_FLOWS, 17, 0, 120 },
		{ "a datagram of a LAN device", NOTED_LAN_FLOWS, 17, 0, 120 },
		{ "return path of a query", NOTED_DNS_NAT, 6, 0, 120 },
		{ "address queried by a LAN device", NOTED_UDP_LOCAL, 0, 0,
		  120 },
		{ "a query not read by the relay", NOTED_QUERIES, 0, 0, 120 },
		{ "the first fragment of a packet", NOTED_FRAGS, 0, 0, 60 },
		{ "a connection after its SYN", NOTED_LAN_FLOWS, 6, 0, 120 },
		{ "a connection closed by both ends", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED | FLOW_OVER, 120 },
		{ "a connection closed by the originator", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED | FLOW_FIN_ORIG, 7440 },
		{ "a connection closed by the responder", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED | FLOW_FIN_REPLY, 7440 },
		{ "a connection", NOTED_LAN_FLOWS, 6, FLOW_ANSWERED, 432000 },
	};
	int young, old, going, ahead;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(t); i++) {
		begin(t[i].table);
		young = add(1, t[i].idle, t[i].proto, t[i].bits);
		old = add(1, t[i].idle + 1, t[i].proto, t[i].bits);
		going = add(1, t[i].idle + 1, t[i].proto,
			    t[i].bits | NOTED_GONE);
		ahead = add(1, -1, t[i].proto, t[i].bits);
		sweep(false);
		check(t[i].what, !rows[young].gone && rows[old].gone &&
					 !rows[going].gone &&
					 !rows[ahead].gone);
	}
	asked = 0;
	sweep(false);
	check("all tables are checked", asked == (1 << NOTED_TABLES) - 1);
}

static void test_silent(void)
{
	static const struct {
		const char *what;
		__u32 table;
		__u8 proto;
		__u32 bits;
		__u32 idle;
		bool judged;
	} t[] = {
		{ "connection, below the idle time", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED, 49, false },
		{ "connection, just below the idle time", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED, 50, true },
		{ "idle connection", NOTED_LAN_FLOWS, 6, FLOW_ANSWERED, 121,
		  true },
		{ "connection idle for days", NOTED_LAN_FLOWS, 6, FLOW_ANSWERED,
		  432000, true },
		{ "already marked as idle", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED | FLOW_SILENT, 121, false },
		{ "closed by one end", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED | FLOW_FIN_REPLY, 121, true },
		{ "closed by both ends", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED | FLOW_OVER, 100, false },
		{ "only a SYN", NOTED_LAN_FLOWS, 6, 0, 100, false },
		{ "being removed", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED | NOTED_GONE, 121, false },
		{ "expired", NOTED_LAN_FLOWS, 6, FLOW_ANSWERED, 432001, false },
		{ "timestamp one second ahead", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED, -1, false },
		{ "a datagram of a LAN device", NOTED_LAN_FLOWS, 17, 0, 100,
		  false },
		{ "return path of a query", NOTED_DNS_NAT, 6, FLOW_ANSWERED,
		  100, false },
	};
	int once = 0, k;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(t); i++) {
		begin(t[i].table);
		add(1, t[i].idle, t[i].proto, t[i].bits);
		sweep(false);
		check(t[i].what,
		      judged[0] == t[i].judged && neighbours[1] == t[i].judged);
	}

	/* 700 LAN devices with three connections each. For every other
	 * connection the kernel reports that no probe is needed.
	 */
	begin(NOTED_LAN_FLOWS);
	for (k = 0; k < 2100; k++)
		add(k / 3, 200, 6, FLOW_ANSWERED);
	sweep(false);
	for (k = 0; k < 700; k++)
		once += neighbours[k] == 1;
	check("each neighbor is probed once", once == 700);
	for (k = 0, once = 0; k < 2100; k++)
		once += judged[k] == 1;
	check("for all idle connections", once == 2100);

	begin(NOTED_LAN_FLOWS);
	for (k = 0; k < 2 * 3000; k++)
		add(k, 200, 6, FLOW_ANSWERED);
	sweep(false);
	for (k = 0, once = 0; k < nentries; k++)
		once += neighbours[k];
	check("at most the number of neighbors in the kernel", once == 1024);
}

/* the most recent entries of a source are kept */
static bool oldest_went(__u64 source)
{
	__u32 newest_gone = 0, oldest_left = -1, seen;
	int i;

	for (i = 0; i < nentries; i++) {
		if (rows[i].flow.noted.source != source)
			continue;
		seen = NOTED_SEEN(rows[i].flow.noted.state);
		if (rows[i].gone && seen > newest_gone)
			newest_gone = seen;
		if (!rows[i].gone && seen < oldest_left)
			oldest_left = seen;
	}
	return newest_gone <= oldest_left;
}

static void test_full(void)
{
	bool foreign = true;
	int i;

	begin(NOTED_LAN_FLOWS);
	for (i = 0; i < 40000; i++)
		add(1, i % 100, 17, 0);
	sweep(true);
	check("a table that is not full keeps recent entries",
	      left_of(1) == 40000);

	begin(NOTED_LAN_FLOWS);
	for (i = 0; i < 300; i++)
		add(2, 50 + i % 50, 17, 0);
	for (i = 0; i < 9000; i++)
		add(3, 20 + i % 90, 17, 0);
	while (nentries < NOTED_MAX)
		add(1, random() % 10, 17, 0);
	sweep(false);
	check("full without a notification", left_of(1) == NOTED_MAX - 9300);
	sweep(true);
	check("sources with fewer entries keep all, regardless of age",
	      left_of(2) == 300 && left_of(3) == 9000);
	check("the largest source keeps the rest of its half",
	      left_of(1) == NOTED_MAX / 2 - 9300 && oldest_went(1));

	begin(NOTED_LAN_FLOWS);
	for (i = 0; i < 100; i++)
		add(3, 90, 17, 0);
	for (i = 0; nentries < NOTED_MAX; i++)
		add(1 + i % 2, i % 77, 17, 0);
	sweep(true);
	check("two equal sources get equal shares",
	      left_of(1) == left_of(2) && left_of(3) == 100 &&
		      left_of(1) == (NOTED_MAX / 2 - 100) / 2 &&
		      oldest_went(1) && oldest_went(2));

	begin(NOTED_LAN_FLOWS);
	for (i = 0; i < NOTED_MAX; i++)
		add(1, 0, 17, 0);
	sweep(true);
	check("all entries of the same second", left_of(1) == NOTED_MAX / 2);

	begin(NOTED_LAN_FLOWS);
	while (nentries < NOTED_MAX)
		add(nentries, nentries % 100, 17, 0);
	sweep(true);
	for (i = 0, asked = 0; i < nentries; i++) {
		asked += !rows[i].gone;
		foreign &= rows[i].gone == (i % 100 > 50) || i % 100 == 49 ||
			   i % 100 == 50;
	}
	check("more sources than entries: the oldest entries are removed",
	      asked == NOTED_MAX / 2 && foreign);

	begin(NOTED_HOST_FLOWS);
	for (i = 0; i < 20000; i++)
		add(5, 60, 17, 0);
	while (nentries < NOTED_MAX) {
		i = add(100 + nentries, 1, 17, 0);
		rows[i].key.saddr.a[0] = htonl(LOCAL + 1);
	}
	sweep(true);
	check("traffic of proxies to LAN devices counts as one source, regardless of the sockets",
	      left_of(5) == NOTED_MAX / 4);
	for (i = 0, asked = 0; i < nentries; i++)
		asked += !rows[i].gone;
	check("and keeps its half", asked == NOTED_MAX / 2);
}

static void test_paths(void)
{
	static const struct {
		const char *what;
		__u8 out;
		__u32 gen;
		bool forgotten;
	} t[] = {
		{ "direct", DIRECT, 1, false },
		{ "proxied", PROXY, 1, true },
		{ "through an interface of its own", WG, 1, true },
		{ "through a removed outbound", DIRECT, 0, true },
		{ "through an unknown outbound", 9, 1, true },
		{ "rejected", OUT_REJECT, 0, false },
		{ "to this host", OUT_LOCAL, 0, false },
	};
	int used, idle, left, held;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(t); i++) {
		begin(NOTED_LAN_FLOWS);
		used = add(1, 10, 17, 0);
		idle = add(1, 121, 17, 0);
		left = add(1, 10, 6, FLOW_ANSWERED);
		rows[left].key.ifindex = WLAN + 1;
		for (int k = 0; k < nentries; k++) {
			rows[k].flow.out = t[i].out;
			rows[k].flow.gen = t[i].gen;
		}
		sweep(false);
		check(t[i].what, !rows[used].gone && !rows[used].forgotten);
		check(t[i].what, rows[idle].gone && rows[left].gone);
		check(t[i].what,
		      rows[idle].forgotten == t[i].forgotten &&
			      rows[left].forgotten == t[i].forgotten);
		check(t[i].what, rows[left].closed == t[i].forgotten &&
					 !rows[idle].closed);
		held = add(1, 10, 6, FLOW_ANSWERED);
		rows[held].flow.out = t[i].out;
		rows[held].flow.gen = t[i].gen;
		sweep_stop();
		check(t[i].what,
		      rows[used].forgotten == t[i].forgotten &&
			      rows[held].forgotten == t[i].forgotten &&
			      rows[held].closed == t[i].forgotten);
	}
}

int main(void)
{
	sweep_open(ADDRS, LAN);
	test_lifetimes();
	report("[EXP-02] lifetime of each type of entry");
	test_silent();
	report("[EXP-08] detection of idle connections, and probes of LAN devices");
	test_full();
	report("[EXP-03] full table: entries of the largest source are removed first");
	test_paths();
	report("[EXP-09] connection tracking entries of removed flows, and interfaces removed from lan");
	return failed != 0;
}
