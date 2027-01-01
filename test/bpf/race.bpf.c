// SPDX-License-Identifier: GPL-2.0-or-later
/* Concurrent access to the flow tables on all CPUs, through the functions used
 * by the programs under test.
 */
#include "../../src/bpf/flow.h"
#include "race.h"

struct config cfg;
struct rule routes[RULE_MAX];
struct rule dns_rules[RULE_MAX];
__u64 full_told;
__u32 wanted;
__u32 last_number;

#define ROUNDS 16384
#define OTHERS 1024

/* One flow is replaced continuously while others are added and removed next to
 * it and it is read and marked as closed.
 */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, NOTED_MAX);
	__type(key, struct flow_key);
	__type(value, struct flow);
} flows SEC(".maps");

__u64 nread, nwritten, nmixed, nmissed, nmarked, nstrayed;

/* The contents of a flow encode its key and its version. */
static __always_inline void make(struct flow_key *key, struct flow *f, __u32 n,
				 __u32 version)
{
	int i;

	__builtin_memset(key, 0, sizeof(*key));
	__builtin_memset(f, 0, sizeof(*f));
	key->sport = bpf_htons(n);
	f->noted.source = version;
	f->gen = version;
	for (i = 0; i < 4; i++)
		f->to.ip.a[i] = bpf_htonl(version);
	f->to.port = bpf_htons(n);
}

static __always_inline bool is_whole(const struct flow *f, __u32 n)
{
	__u32 version = f->gen, differ, i;

	differ = (__u32)f->noted.source ^ version;
	for (i = 0; i < 4; i++)
		differ |= bpf_ntohl(READ_ONCE(f->to.ip.a[i])) ^ version;
	return !differ && f->to.port == bpf_htons(n);
}

static long write_one(__u64 i, void *unused)
{
	__u32 n = i & 1 ? 1 + bpf_get_prandom_u32() % OTHERS : 0;
	struct flow *there;
	struct flow_key key;
	struct flow f;

	(void)unused;
	make(&key, &f, n, bpf_get_prandom_u32());
	there = flow_find(&flows, &key);
	if (n && there)
		noted_remove(&flows, &key, &there->noted,
			     noted_state(&there->noted));
	else if (flow_write(&flows, &key, &f, 0, there) == FLOW_BEGUN)
		__sync_fetch_and_add(&nwritten, 1);
	return 0;
}

static long read_one(__u64 i, void *unused)
{
	__u32 n = 1 + bpf_get_prandom_u32() % OTHERS;
	struct flow_key key;
	struct flow f, *entry;
	bool whole;

	(void)i;
	(void)unused;
	make(&key, &f, 0, 0);
	entry = flow_find(&flows, &key);
	if (!entry) {
		__sync_fetch_and_add(&nmissed, 1);
	} else {
		whole = is_whole(entry, 0);
		copy_aligned(&f, entry, sizeof(f), 8);
		bpf_ktime_get_ns();
		bpf_ktime_get_ns();
		noted_change(&entry->noted, 1, FLOW_OVER);
		if (!whole || !is_whole(entry, 0) || f.gen != entry->gen)
			__sync_fetch_and_add(&nmixed, 1);
		__sync_fetch_and_add(&nmarked, 1);
	}
	make(&key, &f, n, 0);
	entry = flow_find(&flows, &key);
	if (entry && NOTED_BITS(noted_state(&entry->noted)) & FLOW_OVER)
		__sync_fetch_and_add(&nstrayed, 1);
	return 0;
}

SEC("tc")
int writer(struct __sk_buff *skb)
{
	(void)skb;
	bpf_loop(ROUNDS, write_one, NULL, 0);
	return 0;
}

SEC("tc")
int reader(struct __sk_buff *skb)
{
	(void)skb;
	bpf_loop(ROUNDS, read_one, NULL, 0);
	__sync_fetch_and_add(&nread, ROUNDS);
	return 0;
}

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, PUBLISHED(struct words));
} published_words SEC(".maps");

__u64 nreads, missed, mixed;

static __always_inline bool one_piece(const struct words *w, __u32 key)
{
	__u32 differ = w->key ^ key, i;

	for (i = 1; i < WORDS; i++)
		differ |= w->word[i] ^ w->word[0];
	return !differ;
}

/* one key always exists while others are added and removed around it */
static long read_tables(__u64 i, void *unused)
{
	__u32 key = i & 1 ? 0 : bpf_get_prandom_u32() % 64;
	struct words w;

	(void)unused;
	if (published(&published_words, &key, &w)) {
		if (!one_piece(&w, key))
			__sync_fetch_and_add(&mixed, 1);
	} else if (!key) {
		__sync_fetch_and_add(&missed, 1);
	}
	return 0;
}

SEC("tc")
int table_reader(struct __sk_buff *skb)
{
	__u32 key = 0;

	(void)skb;
	if (!bpf_map_lookup_elem(&published_words, &key))
		return 0;
	bpf_loop(ROUNDS, read_tables, NULL, 0);
	__sync_fetch_and_add(&nreads, ROUNDS);
	return 0;
}

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, NOTED_MAX);
	__type(key, struct flow_key);
	__type(value, struct flow);
} many SEC(".maps");

#define SHARE (NOTED_MAX / 4)

struct step {
	__u32 share;
	__u32 what;
};

__u64 ngrown, nrefused, nlost, nforeign;
__u32 first;
__u32 last = TAKE;
/* whether the entry with this number was added */
bool there[NOTED_MAX];

static long grow_one(__u64 i, void *ctx)
{
	const struct step *step = ctx;
	__u32 n = step->share * SHARE + i;
	struct flow_key key;
	struct flow f, *entry;

	if (n >= NOTED_MAX)
		return 1;
	make(&key, &f, n, n);
	key.saddr.a[0] = bpf_htonl(n);
	if (step->what == PUT) {
		there[n] = !bpf_map_update_elem(&many, &key, &f, BPF_NOEXIST);
		__sync_fetch_and_add(there[n] ? &ngrown : &nrefused, 1);
		return 0;
	}
	entry = bpf_map_lookup_elem(&many, &key);
	if (!entry != !there[n])
		__sync_fetch_and_add(&nlost, 1);
	if (entry && !is_whole(entry, n))
		__sync_fetch_and_add(&nforeign, 1);
	if (step->what == TAKE)
		bpf_map_delete_elem(&many, &key);
	return 0;
}

SEC("tc")
int growing(struct __sk_buff *skb)
{
	struct step step = {};

	if (bpf_skb_load_bytes(skb, 0, &step.share, sizeof(step.share)))
		return 0;
	for (step.what = first; step.what <= last; step.what++)
		bpf_loop(SHARE, grow_one, &step, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
