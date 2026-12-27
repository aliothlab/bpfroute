/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What went wrong, counted where it did. Nothing that happens to every packet
 * or connection is counted.
 */
#ifndef BPF_STATS_H
#define BPF_STATS_H

#include "kernel.h"
#include "abi.h"

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_RELAY);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u32);
	__type(value, __u64);
} stats __weak SEC(".maps");

/* A softirq may count between any two instructions of a process's program on
 * the same CPU.
 */
static __always_inline void count(__u32 which)
{
	__u64 *n = bpf_map_lookup_elem(&stats, &which);

	if (n)
		__sync_fetch_and_add(n, 1);
}

#endif
