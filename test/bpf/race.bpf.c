// SPDX-License-Identifier: GPL-2.0-only
/* One flow is replaced again and again by the same, others come and go beside
 * it, and meanwhile it is read: straight from the table, as a program would
 * that trusts what it gets, and by lru_lookup().
 */
#include "../../src/bpf/lru.h"
#include "../../src/bpf/abi.h"

#define ROUNDS (1 << 17)
#define OTHERS 1024

struct nh_key lru_key;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 512);
	__type(key, struct flow_key);
	__type(value, struct flow);
} flows SEC(".maps");

__u64 nread, ntrusted, nmixed, nmissed;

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
	lru_update(&flows, &key, &f, BPF_ANY);
	return 0;
}

static long read_one(__u64 i, void *unused)
{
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
	if (!lru_lookup(&flows, &key, &f))
		__sync_fetch_and_add(&nmissed, 1);
	else if (!is_first(&f))
		__sync_fetch_and_add(&nmixed, 1);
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

char LICENSE[] SEC("license") = "GPL";
