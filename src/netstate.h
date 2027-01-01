/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Interfaces and addresses of this host, always read completely: notifications
 * may be lost, and some changes, such as the removal of an interface, do not
 * cause one for everything they affect.
 */
#ifndef NETSTATE_H
#define NETSTATE_H

#include <net/if.h>
#include <stdbool.h>
#include <stddef.h>
#include <linux/types.h>
#include "bpf/abi.h"

/* type: ARPHRD_*. flags: IFF_*. */
struct net_link {
	__u32 index;
	__u32 flags;
	__u16 type;
	char name[IF_NAMESIZE];
};

/* to: address of the peer for point-to-point links, otherwise the same as ip.
 * broadcast: zero if there is none.
 */
struct net_addr {
	struct ip ip;
	struct ip to;
	struct ip broadcast;
	__u32 len;
	__u32 index;
};

struct netstate {
	struct net_link *links;
	struct net_addr *addrs;
	size_t nlinks, naddrs;
};

/* Replaces the previous contents. Returns false and sets errno on error. */
bool netstate_read(struct netstate *s);
/* returns NULL if there is no such interface */
const struct net_link *netstate_link(const struct netstate *s, __u32 index);
const struct net_link *netstate_link_named(const struct netstate *s,
					   const char *name);
/* First address of a family that other hosts can use, or zero. */
struct ip netstate_address(const struct netstate *s, __u32 index, int family);

#endif
