// SPDX-License-Identifier: GPL-2.0-or-later
/* sweep-check: what is taken out of a table, how old it has to be, and who gives
 * way when there is no room, against a table of this program's own in place of
 * the kernel's. It runs without privileges.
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
#include "../../src/entry.h"
#include "../../src/nl.h"

#define NOW 1000000
#define LOCAL 7

static struct {
	union {
		struct flow_key key;
		__u8 bytes[NOTED_KEY];
	};
	struct flow flow;
	bool gone;
} table[NOTED_MAX];
static int nentries;
/* the table that the entries stand in, all others are empty */
static __u32 filled;
static int failed;

#define SILENCE 1

static int fake_get(const char *path)
{
	return strstr(path, "/silence") ? SILENCE : 0;
}

static int fake_close(int fd)
{
	(void)fd;
	return 0;
}

/* this host's addresses: those that begin with LOCAL */
static int fake_lookup(int fd, const void *key, void *value)
{
	(void)fd;
	(void)value;
	return ((const struct ip *)key)->a[0] == htonl(LOCAL) ? 0 : -1;
}

static __u32 asked;
static bool reading;
/* the entries that the kernel was asked to judge, and the neighbours it was made
 * to ask; those of an odd number are not worth it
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
		if (filled != NOTED_LAN_FLOWS || table[i].gone ||
		    table[i].flow.noted.state != query[k].state)
			abort();
		judged[i]++;
		memset(&query[k], 0xff, sizeof(query[k]));
		query[k].via = (struct neighbour){
			.ifindex = i & 1 ? 0 : 1,
			.ip.a[0] = htonl(table[i].flow.noted.source),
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
		if (query->table != filled || table[i].gone ||
		    table[i].flow.noted.state != query->state)
			abort();
		table[i].gone = true;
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
	if (key_size > sizeof(table->bytes) ||
	    value_size < sizeof(struct noted))
		abort();
	reading = true;
	for (i = 0; i < nentries; i++)
		if (!table[i].gone)
			each(ctx, table[i].bytes, &table[i].flow);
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
	memset(table, 0, nentries * sizeof(table[0]));
	memset(judged, 0, sizeof(judged));
	memset(neighbours, 0, sizeof(neighbours));
	nentries = 0;
	filled = which;
}

static int add(__u64 source, __u32 idle, __u8 proto, __u32 bits)
{
	int i = nentries++;

	table[i].key.saddr.a[0] = htonl(LOCAL);
	table[i].key.saddr.a[1] = htonl(i);
	table[i].key.proto = proto;
	table[i].flow.noted.source = source;
	table[i].flow.noted.state = NOTED_STATE(bits, NOW - idle);
	return i;
}

/* how many of these are left */
static int left_of(__u64 source)
{
	int i, n = 0;

	for (i = 0; i < nentries; i++)
		n += !table[i].gone && table[i].flow.noted.source == source;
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
		{ "a datagram of a LAN host", NOTED_LAN_FLOWS, 17, 0, 120 },
		{ "a query's way back", NOTED_DNS_NAT, 6, 0, 120 },
		{ "the address a LAN host spoke to", NOTED_UDP_LOCAL, 0, 0,
		  120 },
		{ "a query the relay never read", NOTED_QUERIES, 0, 0, 120 },
		{ "the first fragment of a packet", NOTED_FRAGS, 0, 0, 60 },
		{ "a connection with no more than its SYN", NOTED_LAN_FLOWS, 6,
		  0, 120 },
		{ "a connection that both ends have finished", NOTED_LAN_FLOWS,
		  6, FLOW_ANSWERED | FLOW_OVER, 120 },
		{ "a connection that one end has finished", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED | FLOW_FIN_ORIG, 7440 },
		{ "a connection that the other end has finished",
		  NOTED_LAN_FLOWS, 6, FLOW_ANSWERED | FLOW_FIN_REPLY, 7440 },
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
		check(t[i].what, !table[young].gone && table[old].gone &&
					 !table[going].gone &&
					 !table[ahead].gone);
	}
	asked = 0;
	sweep(false);
	check("every table is looked at", asked == (1 << NOTED_TABLES) - 1);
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
		{ "a connection, too early", NOTED_LAN_FLOWS, 6, FLOW_ANSWERED,
		  49, false },
		{ "a connection, soon silent", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED, 50, true },
		{ "a connection, silent", NOTED_LAN_FLOWS, 6, FLOW_ANSWERED,
		  121, true },
		{ "a connection, silent for days", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED, 432000, true },
		{ "one that is known to be", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED | FLOW_SILENT, 121, false },
		{ "one that one end has finished", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED | FLOW_FIN_REPLY, 121, true },
		{ "one that both have", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED | FLOW_OVER, 100, false },
		{ "no more than a SYN", NOTED_LAN_FLOWS, 6, 0, 100, false },
		{ "one that is being taken out", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED | NOTED_GONE, 121, false },
		{ "one that is too old to stay", NOTED_LAN_FLOWS, 6,
		  FLOW_ANSWERED, 432001, false },
		{ "seen a second from now", NOTED_LAN_FLOWS, 6, FLOW_ANSWERED,
		  -1, false },
		{ "a datagram of a LAN host", NOTED_LAN_FLOWS, 17, 0, 100,
		  false },
		{ "a query's way back", NOTED_DNS_NAT, 6, FLOW_ANSWERED, 100,
		  false },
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

	/* 700 LAN hosts with three each; of every other one the kernel says
	 * that it is not worth asking, two of three times
	 */
	begin(NOTED_LAN_FLOWS);
	for (k = 0; k < 2100; k++)
		add(k / 3, 200, 6, FLOW_ANSWERED);
	sweep(false);
	for (k = 0; k < 700; k++)
		once += neighbours[k] == 1;
	check("each neighbour is asked once", once == 700);
	for (k = 0, once = 0; k < 2100; k++)
		once += judged[k] == 1;
	check("for all that is silent", once == 2100);

	begin(NOTED_LAN_FLOWS);
	for (k = 0; k < 2 * 3000; k++)
		add(k, 200, 6, FLOW_ANSWERED);
	sweep(false);
	for (k = 0, once = 0; k < nentries; k++)
		once += neighbours[k];
	check("no more than the kernel can know of", once == 1024);
}

/* the newest of a source are the ones that stay */
static bool oldest_went(__u64 source)
{
	__u32 newest_gone = 0, oldest_left = -1, seen;
	int i;

	for (i = 0; i < nentries; i++) {
		if (table[i].flow.noted.source != source)
			continue;
		seen = NOTED_SEEN(table[i].flow.noted.state);
		if (table[i].gone && seen > newest_gone)
			newest_gone = seen;
		if (!table[i].gone && seen < oldest_left)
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
	check("a table that is not full keeps what is young",
	      left_of(1) == 40000);

	begin(NOTED_LAN_FLOWS);
	for (i = 0; i < 300; i++)
		add(2, 50 + i % 50, 17, 0);
	for (i = 0; i < 9000; i++)
		add(3, 20 + i % 90, 17, 0);
	while (nentries < NOTED_MAX)
		add(1, random() % 10, 17, 0);
	sweep(false);
	check("full, and nobody said so", left_of(1) == NOTED_MAX - 9300);
	sweep(true);
	check("whoever has less than the others keeps all of it, however old",
	      left_of(2) == 300 && left_of(3) == 9000);
	check("the one with the most keeps what is left of a half",
	      left_of(1) == NOTED_MAX / 2 - 9300 && oldest_went(1));

	begin(NOTED_LAN_FLOWS);
	for (i = 0; i < 100; i++)
		add(3, 90, 17, 0);
	for (i = 0; nentries < NOTED_MAX; i++)
		add(1 + i % 2, i % 77, 17, 0);
	sweep(true);
	check("two that ask for as much get as much",
	      left_of(1) == left_of(2) && left_of(3) == 100 &&
		      left_of(1) == (NOTED_MAX / 2 - 100) / 2 &&
		      oldest_went(1) && oldest_went(2));

	begin(NOTED_LAN_FLOWS);
	for (i = 0; i < NOTED_MAX; i++)
		add(1, 0, 17, 0);
	sweep(true);
	check("all in the same second", left_of(1) == NOTED_MAX / 2);

	begin(NOTED_LAN_FLOWS);
	while (nentries < NOTED_MAX)
		add(nentries, nentries % 100, 17, 0);
	sweep(true);
	for (i = 0, asked = 0; i < nentries; i++) {
		asked += !table[i].gone;
		foreign &= table[i].gone == (i % 100 > 50) || i % 100 == 49 ||
			   i % 100 == 50;
	}
	check("more sources than there is room for: the oldest of all go",
	      asked == NOTED_MAX / 2 && foreign);

	begin(NOTED_HOST_FLOWS);
	for (i = 0; i < 20000; i++)
		add(5, 60, 17, 0);
	while (nentries < NOTED_MAX) {
		i = add(100 + nentries, 1, 17, 0);
		table[i].key.saddr.a[0] = htonl(LOCAL + 1);
	}
	sweep(true);
	check("what proxies send to LAN hosts is of one source, from however many sockets",
	      left_of(5) == NOTED_MAX / 4);
	for (i = 0, asked = 0; i < nentries; i++)
		asked += !table[i].gone;
	check("and it keeps its half", asked == NOTED_MAX / 2);
}

int main(void)
{
	sweep_open(0);
	test_lifetimes();
	report("[EXP-02] how long what is noted stays, by what it is");
	test_silent();
	report("[EXP-08] which connections may be silent, and which LAN hosts are asked whether they are there");
	test_full();
	report("[EXP-03] when a table is full, whoever has the most in it gives way");
	return failed != 0;
}
