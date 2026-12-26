/* SPDX-License-Identifier: GPL-2.0-only */
/* What is noted of a flow, and for how long it counts. */
#ifndef BPF_FLOW_H
#define BPF_FLOW_H

#include "packet.h"
#include "policy.h"

static __always_inline __u32 seconds(void)
{
	return bpf_ktime_get_coarse_ns() / 1000000000;
}

/* f: what was noted of the flow. What is returned is where it is noted. */
static __noinline __maybe_unused struct flow *
flow_read(void *map, const struct flow_key *key, struct flow *f)
{
	return entry_read_as(ENTRY(struct flow, struct flow_key), map, key, f);
}

static __always_inline struct flow *
flow_lookup(void *map, const struct flow_key *key, struct flow *f)
{
	struct flow *entry = flow_read(map, key, f);

	return entry && flow_valid(f->out, f->gen) ? entry : NULL;
}

static __always_inline bool flow_idle(const struct flow *f, __u32 now)
{
	return (__s32)(now - FLOW_SEEN(f->state)) > UDP_IDLE;
}

/* stale: whether there is a flow with this key that is to go. If there was
 * none, one that is there by now was noted at the same time and stays.
 */
static __noinline __maybe_unused int flow_write(void *map,
						const struct flow_key *key,
						struct flow *f, __u32 now,
						bool stale)
{
	f->id = entry_new_id();
	f->state = FLOW_STATE(f->id, 0, now);
	entry_put_as(ENTRY(struct flow, struct flow_key), map, key, f,
		     stale ? BPF_ANY : BPF_NOEXIST);
	return 0;
}

/* The flow was seen now, and the ends that done names have finished. The entry
 * may have gone to another flow by now: then the word there has another tag and
 * stays as it is. Which outbound a flow has is never changed in place, so that
 * not even tags that have come round, after 2^30 writes, send one elsewhere.
 * Returns whether it is this change that ends the flow.
 */
static __always_inline bool
flow_change(struct flow *entry, const struct flow *f, __u32 now, __u8 done)
{
	__u64 was = f->state, will, found;
	int i;

	for (i = 0; i < ENTRY_TRIES; i++) {
		will = FLOW_STATE(FLOW_TAG(was), FLOW_DONE(was) | done, now);
		if (will == was)
			return false;
		found = __sync_val_compare_and_swap(&entry->state, was, will);
		if (found == was)
			return FLOW_DONE(was) != FLOW_OVER &&
			       FLOW_DONE(will) == FLOW_OVER;
		if (FLOW_TAG(found) != FLOW_TAG(was))
			return false;
		was = found;
	}
	return false;
}

static __always_inline void flow_reverse(struct flow_key *to,
					 const struct flow_key *from)
{
	__builtin_memset(to, 0, sizeof(*to));
	to->saddr = from->daddr;
	to->daddr = from->saddr;
	to->sport = from->dport;
	to->dport = from->sport;
	to->proto = from->proto;
}

struct asker {
	__u64 bits;
	__u64 who;
	const struct program *program;
};

/* to: where the query goes instead of where it was sent. Of a connection only
 * the first packet is noted.
 */
static __noinline __maybe_unused int note_query(struct __sk_buff *skb,
						const struct pkt *p,
						const struct ip *to,
						const struct asker *asker)
{
	typeof(*dns_query_src.value) query = {
		.data.bits = asker->bits,
		.data.who = asker->who,
		.data.ifindex = p->key.ifindex,
		.key.proto = p->key.proto,
	};
	struct dns_query_key *key = &query.key;

	if (asker->program)
		query.data.program = *asker->program;
	if (key->proto == IPPROTO_UDP) {
		key->number = entry_new_id();
		if (!key->number)
			key->number = entry_new_id();
		skb->priority = key->number;
	} else {
		if (!opens_connection(skb, p))
			return 0;
		key->number = tcp_seq(skb, p);
		key->from = p->key.saddr;
		key->port = p->key.sport;
		key->to = *to;
	}
	query.data.id = entry_new_id();
	entry_put(&dns_query_src, key, &query, BPF_ANY);
	return 0;
}

#endif
