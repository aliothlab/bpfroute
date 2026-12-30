// SPDX-License-Identifier: GPL-2.0-or-later
/* Garbage collection for the maps written by the programs: expired flows, and
 * queries that were never read. The maps are resizable, so deleted entries free
 * memory.
 *
 * TCP connections of LAN hosts that disappeared without FIN or RST would remain
 * for days. They are marked as silent, which hides them from the monitor and
 * the commands. If the host returns, they continue.
 *
 * The time of last use may change at any time, so entries are deleted by a
 * program in the kernel, and only if they have not changed since they were
 * read.
 *
 * Each map is limited to NOTED_MAX entries. When a map is full, the oldest
 * entries of the sources with the most entries are evicted until half of it is
 * free. A source that creates many entries therefore does not affect others.
 *
 * With the entry of a LAN host that used a proxy or an interface of its own, its
 * connection tracking entry is deleted, because the next packet may take another
 * path, see conntrack.h.
 */
#define pr_fmt(...) "sweep: " __VA_ARGS__
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <bpf/bpf.h>
#include "address.h"
#include "conntrack.h"
#include "entry.h"
#include "nl.h"
#include "pin.h"
#include "sweep.h"
#include "lib/container_of.h"
#include "lib/log.h"
#include "lib/loop.h"

/* same as in net/netfilter/nf_conntrack_proto_tcp.c */
#define TCP_IDLE 432000

/* idle time after which a LAN host is probed, so that this happens at least
 * once before UDP_IDLE
 */
#define ASK_AFTER (UDP_IDLE - SWEEP_EVERY - 10)
/* default of net.ipv4.neigh.default.gc_thresh3, the maximum number of
 * neighbours
 */
#define ASK_MAX 1024

/* a map is considered full with fewer free entries than this */
#define FULL_WITHIN (NOTED_MAX / 16)

/* config: the map belongs to a single configuration */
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

/* source and time of last use of an entry */
struct use {
	__u64 source;
	__u32 seen;
};

/* Limit for a source with too many entries: it keeps all entries used after
 * since, and this many of those used at that time.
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
	/* collect the entries, as the map may be full */
	bool count;
	/* too many sources to distinguish them */
	bool one_source;
	struct use *uses;
	size_t n;
	struct limit *limits;
	size_t nlimits;
	/* entries to delete after the map has been read */
	struct expire_query *queries;
	size_t nqueries;
	/* deleted entries whose connection tracking entry is deleted as well */
	struct flow_key *paths;
	size_t npaths;
	struct silence_query *silences;
	size_t nsilences;
};

static int fds[NOTED_TABLES] = { [0 ... NOTED_TABLES - 1] = -1 };
static int expire = -1;
static int silence = -1;
static int outbounds = -1;
static int local_addrs = -1;
static int lan = -1;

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

bool sweep_open(int addrs, int by_iif)
{
	bool ok = open_pin(&expire, true, "expire");
	int i;

	ok &= open_pin(&silence, true, "silence");
	ok &= open_pin(&outbounds, true, "outbounds");
	for (i = 0; i < NOTED_TABLES; i++)
		ok &= open_pin(&fds[i], tables[i].config, tables[i].name);
	local_addrs = addrs;
	lan = by_iif;
	return ok;
}

/* idle time in seconds after which an entry can be deleted */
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

/* make room for one more element, doubling the capacity */
static void *more_room(void *array, size_t n, size_t size)
{
	if (n & (n - 1))
		return array;
	array = reallocarray(array, n ? 2 * n : 1, size);
	if (!array)
		die("out of memory");
	return array;
}

/* Whether packets of the flow were forwarded or delivered by a rule or route of
 * bpfroute. Rejected packets are not tracked.
 */
static bool has_own_path(const struct flow *f)
{
	__u32 out = f->out;
	struct outbound o;

	if (out >= OUT_MAX)
		return false;
	return bpf_map_lookup_elem(outbounds, &out, &o) || o.gen != f->gen ||
	       o.port || o.mark;
}

static void note_path(struct pass *p, const struct flow_key *key,
		      const struct flow *f)
{
	if (!has_own_path(f))
		return;
	p->paths = more_room(p->paths, p->npaths, sizeof(*p->paths));
	p->paths[p->npaths++] = *key;
}

/* An entry that turns out to be in use again loses nothing: its next packet is
 * tracked anew on the same path.
 */
static void forget_paths(struct pass *p)
{
	size_t i;

	for (i = 0; i < p->npaths; i++)
		conntrack_forget(&p->paths[i]);
	free(p->paths);
}

static void take_out(struct pass *p, const void *key, const struct noted *n)
{
	struct expire_query *query;

	p->queries = more_room(p->queries, p->nqueries, sizeof(*query));
	query = &p->queries[p->nqueries++];
	*query = (struct expire_query){ .table = p->table, .state = n->state };
	memcpy(query->key, key, tables[p->table].key_size);
	if (p->table == NOTED_LAN_FLOWS)
		note_path(p, key, container_of(n, struct flow, noted));
}

/* Deleting shrinks the map, which would cause entries to be missed while
 * reading it.
 */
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

/* Let the kernel probe the neighbours. The result is used in the next run. */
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
				"map %s: failed to check for idle connections: %s, retrying in %d s",
				tables[p->table].name, strerror(err),
				SWEEP_EVERY);
			return;
		}
	}
	ask_neighbours(p);
}

/* Replies of proxies to LAN hosts use a separate socket for each remote
 * address. They are counted as a single source.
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

/* The proxy can no longer receive the packets of the connection, and the kernel
 * drops them while its socket exists, see ip_forward().
 */
static void close_proxied(const struct flow_key *key, const struct flow *f)
{
	struct inet_diag_sockid id = {
		.idiag_sport = key->dport,
		.idiag_dport = key->sport,
		.idiag_cookie = { INET_DIAG_NOCOOKIE, INET_DIAG_NOCOOKIE },
	};
	bool v4 = is_v4(&key->saddr);

	if (key->proto != IPPROTO_TCP || !has_own_path(f))
		return;
	memcpy(id.idiag_src, v4 ? &key->daddr.a[3] : key->daddr.a, v4 ? 4 : 16);
	memcpy(id.idiag_dst, v4 ? &key->saddr.a[3] : key->saddr.a, v4 ? 4 : 16);
	nl_close_socket(v4 ? AF_INET : AF_INET6, IPPROTO_TCP, &id);
}

/* Whether the interface of the flow is no longer in lan, or gone. */
static bool left_lan(const struct pass *p, const struct flow_key *key)
{
	__u64 bits;

	return p->table == NOTED_LAN_FLOWS && lan >= 0 &&
	       bpf_map_lookup_elem(lan, &key->ifindex, &bits);
}

static void each_use(void *ctx, const void *key, const void *value)
{
	const struct noted *n = value;
	struct pass *p = ctx;
	__u32 seen = NOTED_SEEN(n->state);

	if (NOTED_BITS(n->state) & NOTED_GONE)
		return;
	if (left_lan(p, key)) {
		close_proxied(key, value);
		take_out(p, key, n);
		return;
	}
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

/* Maximum number of entries per source to keep room entries in total. Returns 0
 * if there are more sources than that.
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

/* The uses must be sorted by by_source(). */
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
	forget_paths(&p);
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
	sweep_again(&next);
}

static void each_path(void *ctx, const void *key, const void *value)
{
	close_proxied(key, value);
	note_path(ctx, key, value);
}

void sweep_stop(void)
{
	struct pass p = { .table = NOTED_LAN_FLOWS };

	entries_each(fds[p.table], tables[p.table].key_size,
		     tables[p.table].value_size, each_path, &p);
	forget_paths(&p);
}

void sweep(bool full)
{
	__u32 i;

	for (i = 0; i < NOTED_TABLES; i++)
		sweep_table(i, full);
}
