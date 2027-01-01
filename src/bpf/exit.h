/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Outbounds bound to an interface, independent of the main routing table. Their
 * packets carry the mark of the outbound, which selects a table with routes
 * through that interface only. Datagrams of unconnected sockets are selected by
 * their source address instead. Since anyone with privileges can change rules
 * and routes, every packet is checked again on egress.
 */
#ifndef BPF_EXIT_H
#define BPF_EXIT_H

#include "kernel.h"
#include "abi.h"
#include "config.h"
#include "count.h"
#include "maps.h"
#include "policy.h"

/* tc_index of packets that have left through the right interface */
#define LEAVES_RIGHT 0xb2f1

static __always_inline struct outbound *exit_of(__u8 out)
{
	__u32 i = out;
	struct outbound *o;

	if (!cfg.exits || out >= OUT_MAX)
		return NULL;
	o = bpf_map_lookup_elem(&outbounds, &i);
	return o && o->mark ? o : NULL;
}

/* 0 if the interface is missing or down. A single word, read without the lock.
 */
static __always_inline __u32 exit_ifindex(__u8 out)
{
	__u32 i = out;
	typeof(exits.value) now = bpf_map_lookup_elem(&exits, &i);

	return now ? READ_ONCE(now->data.ifindex) : 0;
}

static __noinline __maybe_unused bool leaves_by_exit(__u8 out, __u32 ifindex)
{
	if (exit_ifindex(out) == ifindex)
		return true;
	count(STAT_OIF_WRONG);
	return false;
}

/* Traffic of a device to an address of this host goes through lo, where the
 * firewall cannot distinguish it from that of local programs. It is matched like
 * any other, and only allowed if the result is direct.
 */
static __noinline __maybe_unused bool may_visit(const struct ip *ip,
						__u64 matched)
{
	__u8 out;

	if (!ip)
		return false;
	if (loopback(ip))
		return true;
	out = route_of(matched);
	return out < OUT_MAX && !proxy(out) && !exit_of(out);
}

/* key for a decision made before the source address is known */
static __always_inline void from_any(struct flow_key *any,
				     const struct flow_key *key)
{
	*any = *key;
	__builtin_memset(&any->saddr, 0, sizeof(any->saddr));
}

#endif
