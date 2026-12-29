/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The outbounds that leave by one interface, whatever the table main says. What
 * goes there has the mark of the outbound, by which the kernel finds the table
 * that has no other way; a datagram of a socket that is not connected has the
 * address of the interface instead, for which there is a rule as well. On its
 * way out every packet is held against the interface once more: rules and routes
 * are anybody's to change.
 */
#ifndef BPF_EXIT_H
#define BPF_EXIT_H

#include "kernel.h"
#include "abi.h"
#include "config.h"
#include "count.h"
#include "maps.h"

/* in tc_index: a packet that has left by the interface it has to */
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

/* 0 if the interface is not there or down. That is one word, which needs no lock. */
static __always_inline __u32 exit_ifindex(__u8 out)
{
	__u32 i = out;
	typeof(exits.value) now = bpf_map_lookup_elem(&exits, &i);

	return now ? *(volatile __u32 *)&now->data.ifindex : 0;
}

static __noinline __maybe_unused bool leaves_by_exit(__u8 out, __u32 ifindex)
{
	if (exit_ifindex(out) == ifindex)
		return true;
	count(STAT_OIF_WRONG);
	return false;
}

/* what is known of a socket's datagrams to somewhere before they have a source */
static __always_inline void from_any(struct flow_key *any,
				     const struct flow_key *key)
{
	*any = *key;
	__builtin_memset(&any->saddr, 0, sizeof(any->saddr));
}

#endif
