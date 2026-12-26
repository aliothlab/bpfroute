/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef BPF_FLOW_H
#define BPF_FLOW_H

#include "packet.h"
#include "policy.h"

static __always_inline __u32 seconds(void)
{
	return bpf_ktime_get_coarse_ns() / 1000000000;
}

static __always_inline struct flow *flow_of(void *map,
					    const struct flow_key *key)
{
	struct flow *f = bpf_map_lookup_elem(map, key);

	return f && current(f->out, f->gen) ? f : NULL;
}

static __always_inline bool idle(const struct flow *f, __u32 now)
{
	return (__s32)(now - f->seen) > UDP_IDLE;
}

static __always_inline void touch(struct flow *f, __u32 now)
{
	if (f->seen != now)
		f->seen = now;
}

static __always_inline void reverse(struct flow_key *to,
				    const struct flow_key *from)
{
	__builtin_memset(to, 0, sizeof(*to));
	to->saddr = from->daddr;
	to->daddr = from->saddr;
	to->sport = from->dport;
	to->dport = from->sport;
	to->proto = from->proto;
}

static __always_inline void note_asker(const struct pkt *p, __u64 bits)
{
	struct asker who = {};
	struct ask ask = {};

	who.ip = p->key.saddr;
	who.port = p->key.sport;
	who.proto = p->key.proto;
	ask.bits = bits;
	ask.ifindex = p->key.ifindex;
	bpf_map_update_elem(&asks, &who, &ask, BPF_ANY);
}

#endif
