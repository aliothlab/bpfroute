/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What is noted of a flow, and for how long it counts. */
#ifndef BPF_FLOW_H
#define BPF_FLOW_H

#include "kernel.h"
#include "abi.h"
#include "count.h"
#include "entry.h"
#include "maps.h"
#include "packet.h"
#include "policy.h"

/* What became of a flow that was to be noted: it is not, another packet of it was
 * faster, or it begins with this one.
 */
enum { FLOW_LOST, FLOW_THERE, FLOW_BEGUN };

/* the conditions on what the first datagram of a flow holds that hold */
static __always_inline __u64 content_bits(struct __sk_buff *skb,
					  const struct pkt *p)
{
	return cfg.stun_bits && p->key.proto == IPPROTO_UDP && is_stun(skb, p) ?
		       cfg.stun_bits :
		       0;
}

/* a LAN host by a number */
static __always_inline __u64 sender(const struct mac *mac)
{
	__u64 id = 0;

	__builtin_memcpy(&id, mac->a, ETH_ALEN);
	return id;
}

static __always_inline struct flow *flow_find(void *map,
					      const struct flow_key *key)
{
	struct flow *f = bpf_map_lookup_elem(map, key);

	return f && !(NOTED_BITS(noted_state(&f->noted)) & NOTED_GONE) ? f :
									 NULL;
}

static __always_inline struct flow *flow_lookup(void *map,
						const struct flow_key *key)
{
	struct flow *f = flow_find(map, key);

	return f && flow_valid(f->out, f->gen) ? f : NULL;
}

static __always_inline bool flow_idle(const struct flow *f, __u32 now)
{
	return noted_idle(&f->noted, now, UDP_IDLE);
}

/* stale: what was noted for this key and is not to count any more. What another
 * packet of the same sender has noted since counts, and f is that afterwards.
 * Whoever cannot note the flow must not let the packet go.
 */
static __noinline __maybe_unused int flow_write(void *map,
						const struct flow_key *key,
						struct flow *f, __u32 now,
						struct flow *stale)
{
	struct flow *there = stale;
	long err;
	int i;

	f->noted.state = NOTED_STATE(0, now);
	for (i = 0; i < ENTRY_TRIES; i++) {
		if (there == stale && stale)
			noted_remove(map, key, &stale->noted,
				     noted_state(&stale->noted));
		err = noted_add(map, key, f);
		if (!err)
			return FLOW_BEGUN;
		if (err != -EEXIST)
			return FLOW_LOST;
		there = flow_find(map, key);
		if (there && there != stale) {
			if (there->noted.source != f->noted.source)
				break;
			copy_aligned(f, there, sizeof(*f), 8);
			return FLOW_THERE;
		}
	}
	count(STAT_INSERT_FAILED);
	return FLOW_LOST;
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

/* info: of the socket it was sent from, NULL if that is a LAN host's */
struct asker {
	__u64 bits;
	__u64 who;
	const struct sock_info *info;
};

static __always_inline __u32 query_number(void)
{
	__u32 zero = 0, *last = bpf_map_lookup_elem(&last_query, &zero), n;

	if (!last)
		return 0;
	n = __sync_fetch_and_add(last, 1) + 1;
	return n ? n : __sync_fetch_and_add(last, 1) + 1;
}

/* to: where the query goes instead of where it was sent. Of a connection only
 * the first packet is noted. Returns whether the relay will know who asks.
 */
static __noinline __maybe_unused bool note_query(struct __sk_buff *skb,
						 const struct pkt *p,
						 const struct ip *to,
						 const struct asker *asker)
{
	struct dns_query_key key = { .proto = p->key.proto };
	struct dns_query_src query = {
		.noted.state = NOTED_STATE(0, seconds()),
		.noted.source = asker->who,
		.bits = asker->bits,
		.ifindex = p->key.ifindex,
	};
	long err;

	if (asker->info) {
		/* or the origin: they stand in the same place */
		query.program = asker->info->program;
		query.device = asker->info->device;
	}
	if (key.proto == IPPROTO_UDP) {
		key.number = query_number();
		skb->priority = key.number;
	} else {
		if (!opens_connection(skb, p))
			return true;
		key.number = tcp_seq(skb, p);
		key.from = p->key.saddr;
		key.port = p->key.sport;
		key.to = *to;
	}
	err = noted_add(&dns_query_src, &key, &query);
	return !err || err == -EEXIST;
}

#endif
