/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Error counters. Nothing that happens for every packet or connection is
 * counted.
 */
#ifndef COUNT_H
#define COUNT_H

#include "kernel.h"
#include "stats.h"

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_SLOTS);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u32);
	__type(value, __u64);
} stats __weak SEC(".maps");

/* Atomic, because a softirq may interrupt a program on the same CPU. */
static __always_inline void count(__u32 which)
{
	__u64 *n = bpf_map_lookup_elem(&stats, &which);

	if (n)
		__sync_fetch_and_add(n, 1);
}

#endif
