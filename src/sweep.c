// SPDX-License-Identifier: GPL-2.0-or-later
/* Taking out of the kernel what was noted and is of no use any more: of flows
 * that are over or silent for too long, of queries nobody came for. The tables
 * are as large as what is in them, so what goes is given back.
 *
 * A connection of a LAN host that is gone would stay for days: a phone that leaves
 * says nothing. It is marked as silent here, for those who tell what is open, and
 * goes on if the phone comes back.
 *
 * An entry says itself when it was last of use. That may change until it is
 * gone, so a program in the kernel takes it out, and only as it was read here.
 *
 * A table takes no more than NOTED_MAX entries. When one is full, whoever has
 * more in it than the others loses the oldest of them, until half of it is
 * free: what somebody begins in great number costs others nothing.
 */
#define pr_fmt(...) "sweep: " __VA_ARGS__
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netinet/in.h>
#include <bpf/bpf.h>
#include "entry.h"
#include "nl.h"
#include "pin.h"
#include "sweep.h"
#include "lib/log.h"
#include "lib/loop.h"

/* as long as net/netfilter/nf_conntrack_proto_tcp.c gives a connection */
#define TCP_IDLE 432000

/* A LAN host is asked whether it is there before a connection of it has been
 * silent for long enough to be judged, at least once.
 */
#define ASK_AFTER (UDP_IDLE - SWEEP_EVERY - 10)
/* net.ipv4.neigh.default.gc_thresh3: the kernel knows no more of them at once */
#define ASK_MAX 1024

/* fewer than this many entries below NOTED_MAX, a table counts as full */
#define FULL_WITHIN (NOTED_MAX / 16)

/* config: it belongs to a configuration alone */
static const struct {
	const char *name;
	size_t key_size, value_size;
	bool config;
} tables[NOTED_TABLES] = {
	[NOTED_HOST_FLOWS] = { "host_flows", sizeof(struct flow_key),
			       sizeof(struct flow), false },
	[NOTED_LAN_FLOWS] = { "lan_flows", sizeof(struct flow_key),
			      sizeof(struct flow), false },
	[NOTED_DNS_NAT] = { "dns_nat", sizeof(struct flow_key),
			    sizeof(struct flow), false },
	[NOTED_UDP_LOCAL] = { "udp_local_addrs", sizeof(struct udp_local_key),
			      sizeof(struct udp_local_addr), false },
	[NOTED_FRAGS] = { "frag_verdicts", sizeof(struct frag_key),
			  sizeof(struct verdict), true },
	[NOTED_QUERIES] = { "dns_query_src", sizeof(struct dns_query_key),
			    sizeof(struct dns_query_src), true },
};

/* one entry: whose it is and when it was last of use */
struct use {
	__u64 source;
	__u32 seen;
};

/* A source that has too many keeps what was seen after since, and of what was
 * seen then, as many as this.
 */
struct limit {
	__u64 source;
	__u32 since;
	__u32 then;
};

struct pass {
	__u32 table;
	__u32 now;
	__u32 taken;
	/* of a table that may be full */
	bool count;
	/* there are too many sources to tell them apart */
	bool one_source;
	struct use *uses;
	size_t n;
	struct limit *limits;
	size_t nlimits;
	/* what is to be taken out once all is read */
	struct expire_query *queries;
	size_t nqueries;
	struct silence_query *silences;
	size_t nsilences;
};

static int fds[NOTED_TABLES] = { [0 ... NOTED_TABLES - 1] = -1 };
static int expire = -1;
static int silence = -1;
static int local_addrs = -1;

static bool open_pin(int *fd, bool config, const char *name)
{
	char path[64];

	if (*fd >= 0)
		close(*fd);
	snprintf(path, sizeof(path), "%s/%s", config ? CONFIG_DIR : PIN_DIR,
		 name);
	*fd = bpf_obj_get(path);
	return *fd >= 0;
}

bool sweep_open(int addrs)
{
	bool ok = open_pin(&expire, true, "expire");
	int i;

	ok &= open_pin(&silence, true, "silence");
	for (i = 0; i < NOTED_TABLES; i++)
		ok &= open_pin(&fds[i], tables[i].config, tables[i].name);
	local_addrs = addrs;
	return ok;
}

/* seconds without a packet after which nobody misses the entry */
static __u32 idle_limit(const struct pass *p, const void *key,
			const struct noted *n)
{
	__u32 bits = NOTED_BITS(n->state);

	if (p->table == NOTED_FRAGS)
		return FRAG_IDLE;
	if (p->table != NOTED_LAN_FLOWS ||
	    ((const struct flow_key *)key)->proto != IPPROTO_TCP ||
	    (bits & FLOW_OVER) == FLOW_OVER || !(bits & FLOW_ANSWERED))
		return UDP_IDLE;
	return bits & FLOW_OVER ? TCP_QUIET : TCP_IDLE;
}

/* room for one more, which doubles when it is full */
static void *more_room(void *array, size_t n, size_t size)
{
	if (n & (n - 1))
		return array;
	array = reallocarray(array, n ? 2 * n : 1, size);
	if (!array)
		die("out of memory");
	return array;
}

static void take_out(struct pass *p, const void *key, const struct noted *n)
{
	struct expire_query *query;

	p->queries = more_room(p->queries, p->nqueries, sizeof(*query));
	query = &p->queries[p->nqueries++];
	*query = (struct expire_query){ .table = p->table, .state = n->state };
	memcpy(query->key, key, tables[p->table].key_size);
}

/* The table shrinks meanwhile, and who reads it then does not see all. */
static void take_out_all(struct pass *p)
{
	LIBBPF_OPTS(bpf_test_run_opts, run);
	size_t at, n;

	p->taken = 0;
	for (at = 0; at < p->nqueries; at += n) {
		n = p->nqueries - at < EXPIRE_MAX ? p->nqueries - at :
						    EXPIRE_MAX;
		run.data_in = &p->queries[at];
		run.data_size_in = n * sizeof(*p->queries);
		if (bpf_prog_test_run_opts(expire, &run))
			pr_ratelimited(
				LOG_WARNING,
				"map %s: failed to delete entries: %s, retrying in %d s",
				tables[p->table].name, strerror(errno),
				SWEEP_EVERY);
		else
			p->taken += run.retval;
	}
	p->nqueries = 0;
}

static bool may_be_silent(const struct pass *p, const struct flow_key *key,
			  const struct noted *n)
{
	__u32 bits = NOTED_BITS(n->state);

	return p->table == NOTED_LAN_FLOWS && key->proto == IPPROTO_TCP &&
	       bits & FLOW_ANSWERED && !(bits & FLOW_SILENT) &&
	       (bits & FLOW_OVER) != FLOW_OVER &&
	       (__s32)(p->now - NOTED_SEEN(n->state)) >= ASK_AFTER;
}

static int by_neighbour(const void *a, const void *b)
{
	const struct silence_query *x = a, *y = b;

	return memcmp(&x->via, &y->via, sizeof(x->via));
}

/* The kernel finds out which LAN hosts are there, and tells the next time. */
static void ask_neighbours(struct pass *p)
{
	const struct silence_query *q = p->silences;
	int nasked = 0;
	size_t i;

	qsort(p->silences, p->nsilences, sizeof(*q), by_neighbour);
	for (i = 0; i < p->nsilences && nasked < ASK_MAX; i++) {
		if (!q[i].via.ifindex || (i && !by_neighbour(&q[i], &q[i - 1])))
			continue;
		nl_ask_neighbour(&q[i].via);
		nasked++;
	}
}

static void find_silent(struct pass *p)
{
	LIBBPF_OPTS(bpf_test_run_opts, run);
	size_t at, n;
	int err;

	if (!p->nsilences)
		return;
	for (at = 0; at < p->nsilences; at += n) {
		n = p->nsilences - at < SILENCE_MAX ? p->nsilences - at :
						      SILENCE_MAX;
		run.data_out = &p->silences[at];
		run.data_in = run.data_out;
		run.data_size_out = n * sizeof(*p->silences);
		run.data_size_in = run.data_size_out;
		err = bpf_prog_test_run_opts(silence, &run) ? errno :
		      run.retval != n			    ? EIO :
							      0;
		if (err) {
			pr_ratelimited(
				LOG_WARNING,
				"map %s: failed to look for silent connections: %s, retrying in %d s",
				tables[p->table].name, strerror(err),
				SWEEP_EVERY);
			return;
		}
	}
	ask_neighbours(p);
}

/* What proxies send to LAN hosts comes from the addresses these spoke to, and
 * from a socket for each: it is all of one source.
 */
static __u64 source_of(const struct pass *p, const void *key,
		       const struct noted *n)
{
	const struct flow_key *flow = key;
	__u8 one;

	if (p->one_source)
		return 0;
	if (p->table == NOTED_HOST_FLOWS &&
	    bpf_map_lookup_elem(local_addrs, &flow->saddr, &one))
		return 0;
	return n->source;
}

static void each_use(void *ctx, const void *key, const void *value)
{
	const struct noted *n = value;
	struct pass *p = ctx;
	__u32 seen = NOTED_SEEN(n->state);

	if (NOTED_BITS(n->state) & NOTED_GONE)
		return;
	if ((__s32)(p->now - seen) > (__s32)idle_limit(p, key, n)) {
		take_out(p, key, n);
		return;
	}
	if (may_be_silent(p, key, n)) {
		p->silences = more_room(p->silences, p->nsilences,
					sizeof(*p->silences));
		p->silences[p->nsilences++] = (struct silence_query){
			.key = *(const struct flow_key *)key,
			.state = n->state,
		};
	}
	if (!p->count)
		return;
	p->uses = more_room(p->uses, p->n, sizeof(*p->uses));
	p->uses[p->n++] = (struct use){ source_of(p, key, n), seen };
}

static int by_source(const void *a, const void *b)
{
	const struct use *x = a, *y = b;

	if (x->source != y->source)
		return x->source > y->source ? 1 : -1;
	return ((__s32)(y->seen - x->seen) > 0) -
	       ((__s32)(y->seen - x->seen) < 0);
}

static int by_number(const void *a, const void *b)
{
	const __u32 *x = a, *y = b;

	return (*x > *y) - (*x < *y);
}

static size_t end_of_source(const struct pass *p, size_t i)
{
	size_t end = i;

	while (end < p->n && p->uses[end].source == p->uses[i].source)
		end++;
	return end;
}

/* How many entries every source may keep so that room are kept in all; 0 if
 * there are more sources than that.
 */
static __u32 entries_per_source(const struct pass *p, __u32 room)
{
	__u32 *numbers = calloc(p->n, sizeof(*numbers)), n = 0, i, each = 0;
	size_t at, end;

	if (!numbers)
		die("out of memory");
	for (at = 0; at < p->n; at = end) {
		end = end_of_source(p, at);
		numbers[n++] = end - at;
	}
	qsort(numbers, n, sizeof(*numbers), by_number);
	for (i = 0; i < n; i++) {
		each = room / (n - i);
		if (numbers[i] > each)
			break;
		room -= numbers[i];
	}
	free(numbers);
	return each;
}

/* The uses are in the order of by_source(). */
static void find_limits(struct pass *p)
{
	__u32 each = entries_per_source(p, NOTED_MAX / 2);
	struct limit *l;
	size_t i, at, end;

	if (!each) {
		for (i = 0; i < p->n; i++)
			p->uses[i].source = 0;
		qsort(p->uses, p->n, sizeof(*p->uses), by_source);
		each = NOTED_MAX / 2;
		p->one_source = true;
	}
	p->limits = calloc(p->n / each + 1, sizeof(*p->limits));
	if (!p->limits)
		die("out of memory");
	for (at = 0; at < p->n; at = end) {
		end = end_of_source(p, at);
		if (end - at <= each)
			continue;
		l = &p->limits[p->nlimits++];
		l->source = p->uses[at].source;
		l->since = p->uses[at + each - 1].seen;
		for (i = at + each; i > at && p->uses[i - 1].seen == l->since;
		     i--)
			l->then++;
	}
}

static int is_source(const void *key, const void *limit)
{
	const __u64 *source = key;
	const struct limit *l = limit;

	return (*source > l->source) - (*source < l->source);
}

static void each_over(void *ctx, const void *key, const void *value)
{
	const struct noted *n = value;
	struct pass *p = ctx;
	__u32 seen = NOTED_SEEN(n->state);
	__u64 source = source_of(p, key, n);
	struct limit *l;

	if (NOTED_BITS(n->state) & NOTED_GONE)
		return;
	l = bsearch(&source, p->limits, p->nlimits, sizeof(*l), is_source);
	if (!l || (__s32)(seen - l->since) > 0)
		return;
	if (seen == l->since && l->then) {
		l->then--;
		return;
	}
	take_out(p, key, n);
}

static void sweep_table(__u32 table, bool full)
{
	struct pass p = { .table = table,
			  .now = loop_now() / 1000,
			  .count = full };
	size_t key = tables[table].key_size, value = tables[table].value_size;
	bool ok = entries_each(fds[table], key, value, each_use, &p);

	take_out_all(&p);
	if (ok && p.n > NOTED_MAX - FULL_WITHIN) {
		qsort(p.uses, p.n, sizeof(*p.uses), by_source);
		find_limits(&p);
		ok = entries_each(fds[table], key, value, each_over, &p);
		take_out_all(&p);
		pr_ratelimited(LOG_NOTICE,
			       "map %s: full, evicted %u oldest entries",
			       tables[table].name, p.taken);
	}
	if (!ok)
		pr_ratelimited(LOG_WARNING,
			       "map %s: failed to read: %s, retrying in %d s",
			       tables[table].name, strerror(errno),
			       SWEEP_EVERY);
	find_silent(&p);
	free(p.silences);
	free(p.queries);
	free(p.uses);
	free(p.limits);
}

static void sweep_again(struct timer *t);
static struct timers every = { .ms = SWEEP_EVERY * 1000, .fire = sweep_again };

static void sweep_again(struct timer *t)
{
	sweep(false);
	timer_set(&every, t);
}

void sweep_start(void)
{
	static struct timer next;

	timers_add(&every);
	timer_set(&every, &next);
}

void sweep(bool full)
{
	__u32 i;

	for (i = 0; i < NOTED_TABLES; i++)
		sweep_table(i, full);
}
