/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the monitor is told. Both ends are of the same start of the daemon: a
 * change here needs no other ABI.
 */
#ifndef EVENT_H
#define EVENT_H

#include "abi.h"

enum {
	EVENT_HOST,
	EVENT_LAN,
	EVENT_INBOUND,
	EVENT_CLOSED,
	EVENT_LISTEN,
};

#define EVENT_FORCED 1
#define EVENT_PROXY 2
#define EVENT_DEVICE 4
#define EVENT_FROM_LAN 8

/* What the monitor is told: a flow and the rule that decided it, a flow or a
 * socket that is over, who listens on an address and port. An address the kernel
 * has not chosen yet is zero. ifindex: the interface that what came in for this
 * host did so on, one of lan if EVENT_FROM_LAN; 0 if there is none to tell of.
 */
#define EVENT_RING (256 * 1024)
#define EVENT_WAKE_NS 20000000

struct flow_event {
	__u64 cookie;
	__u64 bits;
	__u64 process;
	DECLARE_PROGRAM_OR_DEVICE();
	struct flow_key key;
	__u32 pid;
	__u32 uid;
	__u16 rule;
	__u8 what;
	__u8 out;
	struct mac mac;
	__u16 flags;
	__u16 pad;
	__u32 ifindex;
};

#endif
