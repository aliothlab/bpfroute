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
 * Each map is limited to NOTED_MAX entries. When a map is full, half of it is
 * evicted, see lib/evict.h.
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
#include "lib/array.h"
#include "lib/evict.h"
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
	[NOTED_UDP_LOCAL] = { "udp_local_addrs", sizeof(struct udp_local_key),
			      sizeof(struct udp_local_addr), false },
	[NOTED_FRAGS] = { "frag_verdicts", sizeof(struct frag_key),
			  sizeof(struct verdict), true },
	[NOTED_QUERIES] = { "dns_query_src", sizeof(__u32),
			    sizeof(struct dns_query_src), true },
};

struct pass {
	__u32 table;
	__u32 now;
	__u32 taken;
	/* keep a copy of the entries, as the map may be full */
	bool count;
	void *entries;
	struct claim *claims;
	size_t n;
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
	if ((p->table != NOTED_LAN_FLOWS && p->table != NOTED_HOST_FLOWS) ||
	    ((const struct flow_key *)key)->proto != IPPROTO_TCP)
		return UDP_IDLE;
	/* deleted when the connection is closed */
	if (p->table == NOTED_HOST_FLOWS)
		return INT32_MAX;
	if ((bits & FLOW_OVER) == FLOW_OVER || !(bits & FLOW_ANSWERED))
		return UDP_IDLE;
	return bits & FLOW_OVER ? TCP_QUIET : TCP_IDLE;
}

/* Whether packets of the flow were forwarded or delivered by a rule or route of
 * bpfroute. Rejected packets are not tracked.
 */
static bool has_own_path(const struct flow *f)
{
	__u32 out = f->out;
	struct outbound o;

	if (out == OUT_RELAY)
		return true;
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
	*array_push(p->paths, p->npaths) = *key;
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

static void take_out(struct pass *p, const void *key, const void *value)
{
	const struct noted *n = value;
	struct expire_query *query;

	query = array_push(p->queries, p->nqueries);
	*query = (struct expire_query){ .table = p->table, .state = n->state };
	memcpy(query->key, key, tables[p->table].key_size);
	if (p->table == NOTED_LAN_FLOWS)
		note_path(p, key, value);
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

/* Copies of the entries consist of the key and the value, which is aligned. */
static size_t value_offset(const struct pass *p)
{
	return __ALIGN_KERNEL(tables[p->table].key_size, alignof(struct noted));
}

static char *copy_of(const struct pass *p, size_t index)
{
	return (char *)p->entries +
	       index * (value_offset(p) + tables[p->table].value_size);
}

static void keep(struct pass *p, const void *key, const void *value)
{
	const size_t value_size = tables[p->table].value_size;
	const struct noted *n = value;
	size_t kept = p->n;

	p->entries = array_grow(p->entries, kept, value_offset(p) + value_size);
	memcpy(copy_of(p, kept), key, tables[p->table].key_size);
	memcpy(copy_of(p, kept) + value_offset(p), value, value_size);
	*array_push(p->claims, p->n) = (struct claim){
		.source = source_of(p, key, n),
		.age = (__s32)(p->now - NOTED_SEEN(n->state)),
		.index = kept,
	};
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
		take_out(p, key, value);
		return;
	}
	if ((__s32)(p->now - seen) > (__s32)idle_limit(p, key, n)) {
		take_out(p, key, value);
		return;
	}
	if (may_be_silent(p, key, n))
		*array_push(p->silences, p->nsilences) = (struct silence_query){
			.key = *(const struct flow_key *)key,
			.state = n->state,
		};
	if (p->count)
		keep(p, key, value);
}

static void evict(struct pass *p)
{
	const char *entry;
	size_t i;

	evict_order(p->claims, p->n);
	for (i = NOTED_MAX / 2; i < p->n; i++) {
		entry = copy_of(p, p->claims[i].index);
		take_out(p, entry, entry + value_offset(p));
	}
	take_out_all(p);
	pr_ratelimited(LOG_NOTICE, "map %s: full, evicted %u oldest entries",
		       tables[p->table].name, p->taken);
}

static void sweep_table(__u32 table, bool full)
{
	struct pass p = { .table = table,
			  .now = loop_now() / 1000,
			  .count = full };
	bool ok = entries_each(fds[table], tables[table].key_size,
			       tables[table].value_size, each_use, &p);

	take_out_all(&p);
	if (ok && p.n > NOTED_MAX - FULL_WITHIN)
		evict(&p);
	if (!ok)
		pr_ratelimited(LOG_WARNING,
			       "map %s: failed to read: %s, retrying in %d s",
			       tables[table].name, strerror(errno),
			       SWEEP_EVERY);
	find_silent(&p);
	forget_paths(&p);
	free(p.silences);
	free(p.queries);
	free(p.claims);
	free(p.entries);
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
