// SPDX-License-Identifier: GPL-2.0-or-later
#include "kernel.h"
#include "config.h"
#include "maps.h"

/* configuration, written before any program is attached */
struct config cfg;
struct rule routes[RULE_MAX];
struct rule dns_rules[RULE_MAX];
__u64 class_bits[256];
__u16 lpm4_top[1 << 16];

/* time of the last early wakeup of the monitor */
__u64 event_woken;
/* time the daemon was last told that a map is full */
__u64 full_told;
/* Pending work of the daemon, WAKE_*. Cleared when the daemon reads it. */
__u32 wanted;
/* of a flow to the DNS relay */
__u32 last_number;

char LICENSE[] SEC("license") = "GPL";
