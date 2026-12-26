// SPDX-License-Identifier: GPL-2.0-only
/* One flow is replaced again and again by the same, others come and go beside
 * it, and meanwhile it is read, straight from the table, as a program would
 * that trusts what it gets, and by entry_read(); and it is marked as over.
 */
#include "../../src/bpf/flow.h"
#include "race.h"

#define ROUNDS (1 << 17)
#define OTHERS 1024

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 512);
	__type(key, struct flow_key);
	__type(value, ENTRY(struct flow, struct flow_key));
} flows SEC(".maps");

__u64 nread, ntrusted, nmixed, nmissed, nmarked, nstrayed;

static __always_inline void make(struct flow_key *key, struct flow *f, __u32 n)
{
	int i;

	__builtin_memset(key, 0, sizeof(*key));
	__builtin_memset(f, 0, sizeof(*f));
	key->sport = n;
	f->source = 7;
	f->gen = n;
	f->out = n & 0x1f;
	for (i = 0; i < 4; i++)
		f->to.ip.a[i] = n;
	f->to.port = n;
}

static __always_inline bool is_first(const struct flow *f)
{
	return f->source == 7 && !f->gen && !f->out && !f->to.ip.a[0] &&
	       !f->to.ip.a[1] && !f->to.ip.a[2] && !f->to.ip.a[3] &&
	       !f->to.port;
}

static long write_one(__u64 i, void *unused)
{
	__u32 n = i & 1 ? 1 + bpf_get_prandom_u32() % OTHERS : 0;
	struct flow_key key;
	struct flow f;

	(void)unused;
	make(&key, &f, n);
	flow_write(&flows, &key, &f, 0, true);
	return 0;
}

static long read_one(__u64 i, void *unused)
{
	__u32 n = 1 + bpf_get_prandom_u32() % OTHERS;
	struct flow_key key;
	struct flow f, *entry;

	(void)i;
	(void)unused;
	make(&key, &f, 0);
	entry = bpf_map_lookup_elem(&flows, &key);
	if (entry && entry->source == 7) {
		bpf_ktime_get_ns();
		bpf_ktime_get_ns();
		if (!is_first(entry))
			__sync_fetch_and_add(&ntrusted, 1);
	}
	entry = flow_read(&flows, &key, &f);
	if (!entry) {
		__sync_fetch_and_add(&nmissed, 1);
	} else {
		if (!is_first(&f) || FLOW_TAG(f.state) != FLOW_ID_TAG(f.id))
			__sync_fetch_and_add(&nmixed, 1);
		bpf_ktime_get_ns();
		if (flow_change(entry, &f, 1, FLOW_OVER))
			__sync_fetch_and_add(&nmarked, 1);
	}
	make(&key, &f, n);
	if (flow_read(&flows, &key, &f) && FLOW_DONE(f.state))
		__sync_fetch_and_add(&nstrayed, 1);
	return 0;
}

SEC("raw_tp")
int writer(void *ctx)
{
	(void)ctx;
	bpf_loop(ROUNDS, write_one, NULL, 0);
	return 0;
}

SEC("raw_tp")
int reader(void *ctx)
{
	(void)ctx;
	bpf_loop(ROUNDS, read_one, NULL, 0);
	__sync_fetch_and_add(&nread, ROUNDS);
	return 0;
}

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, PUBLISHED(struct words));
} published_words SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, struct words);
} plain_words SEC(".maps");

__u64 nreads, missed, mixed, plain_missed, plain_mixed;

static __always_inline bool one_piece(const struct words *w, __u32 key)
{
	__u32 differ = w->key ^ key, i;

	for (i = 1; i < WORDS; i++)
		differ |= w->word[i] ^ w->word[0];
	return !differ;
}

/* one key is always there while others come and go around it */
static long write_plain(__u64 i, void *unused)
{
	__u32 key = i & 1 ? 0 : 1 + bpf_get_prandom_u32() % 63, n;
	struct words w = { .key = key };

	(void)unused;
	if (i % 8 == 2) {
		bpf_map_delete_elem(&plain_words, &key);
		return 0;
	}
	for (n = 0; n < WORDS; n++)
		w.word[n] = i;
	bpf_map_update_elem(&plain_words, &key, &w, BPF_ANY);
	return 0;
}

SEC("tc")
int plain_writer(struct __sk_buff *skb)
{
	(void)skb;
	bpf_loop(ROUNDS, write_plain, NULL, 0);
	return 0;
}

static long read_tables(__u64 i, void *unused)
{
	__u32 key = i & 1 ? 0 : bpf_get_prandom_u32() % 64;
	struct words w, *plain;

	(void)unused;
	if (published(&published_words, &key, &w)) {
		if (!one_piece(&w, key))
			__sync_fetch_and_add(&mixed, 1);
	} else if (!key) {
		__sync_fetch_and_add(&missed, 1);
	}
	plain = bpf_map_lookup_elem(&plain_words, &key);
	if (plain) {
		w = *plain;
		if (!one_piece(&w, key))
			__sync_fetch_and_add(&plain_mixed, 1);
	} else if (!key) {
		__sync_fetch_and_add(&plain_missed, 1);
	}
	return 0;
}

SEC("tc")
int table_reader(struct __sk_buff *skb)
{
	__u32 key = 0;

	(void)skb;
	if (!bpf_map_lookup_elem(&published_words, &key) ||
	    !bpf_map_lookup_elem(&plain_words, &key))
		return 0;
	bpf_loop(ROUNDS, read_tables, NULL, 0);
	__sync_fetch_and_add(&nreads, ROUNDS);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
