// SPDX-License-Identifier: GPL-2.0-or-later
#include "kernel.h"
#include "config.h"
#include "maps.h"

/* The configuration as the programs read it, written before any is attached. */
struct config cfg;
struct rule routes[RULE_MAX];
struct rule dns_rules[RULE_MAX];
__u64 class_bits[256];
__u16 lpm4_top[1 << 16];

/* when the monitor was last called early */
__u64 event_woken;
/* when the daemon was last told that a table is full */
__u64 full_told;
/* what the daemon has to do, WAKE_*; it takes them out when it wakes */
__u32 wanted;

char LICENSE[] SEC("license") = "GPL";
