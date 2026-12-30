/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Events for the monitor. Both sides belong to the same instance of the daemon,
 * so changes here do not affect the ABI.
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

/* Types: a flow and the rule that matched, the end of a flow or socket, and a
 * listening socket. The source address is zero if the kernel has not chosen it
 * yet. ifindex is the ingress interface of incoming connections, or 0 if
 * unknown. EVENT_FROM_LAN is set if it belongs to lan.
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
