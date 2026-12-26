/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef BPF_FLOW_H
#define BPF_FLOW_H

#include "packet.h"
#include "policy.h"

static __always_inline __u32 seconds(void)
{
	return bpf_ktime_get_coarse_ns() / 1000000000;
}

/* f: what was noted of the flow. What is returned is where it is noted. */
static __always_inline struct flow *
flow_of(void *map, const struct flow_key *key, struct flow *f)
{
	struct flow *entry = lru_lookup(map, key, f);

	return entry && current(f->out, f->gen) ? entry : NULL;
}

static __always_inline bool idle(const struct flow *f, __u32 now)
{
	return (__s32)(now - f->seen) > UDP_IDLE;
}

static __always_inline void touch(struct flow *entry, const struct flow *f,
				  __u32 now)
{
	if (f->seen != now)
		entry->seen = now;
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

static __always_inline void note_asker(const struct pkt *p, __u64 bits,
				       __u64 id)
{
	struct asker who = {};
	struct ask ask = {};

	who.ip = p->key.saddr;
	who.port = p->key.sport;
	who.proto = p->key.proto;
	ask.bits = bits;
	ask.who = id;
	ask.ifindex = p->key.ifindex;
	lru_update(&asks, &who, &ask, BPF_ANY);
}

#endif
