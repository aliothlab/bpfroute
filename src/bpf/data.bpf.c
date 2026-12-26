// SPDX-License-Identifier: GPL-2.0-only
#include "lru.h"
#include "maps.h"

/* The configuration as the programs read it, written before any is attached. */
struct config cfg;
struct rule routes[RULE_MAX];
struct rule dns_rules[RULE_MAX];
__u64 class_bits[256];
__u16 tops[1 << 16];
/* the one that the table nh_key holds */
struct nh_key lru_key;

/* when the monitor was last called early */
__u64 seen_woke;

char LICENSE[] SEC("license") = "GPL";
