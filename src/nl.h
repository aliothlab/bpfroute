/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Netlink requests. */
#ifndef NL_H
#define NL_H

#include <stdbool.h>
#include <stddef.h>
#include <linux/fib_rules.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/types.h>
#include "bpf/config.h"

/* delay in seconds before a failed request is repeated */
#define NET_RETRY 5

/* A request with space for attributes, like struct libbpf_nla_req. */
struct nl_req {
	struct nlmsghdr h;
	union {
		struct fib_rule_hdr rule;
		struct ndmsg neigh;
		struct rtmsg route;
	};
	char attrs[256];
};

int nl_open(int protocol, __u32 groups);
void nl_put(struct nl_req *req, int type, const void *data, size_t len);
/* returns 0 or a negative error code from the kernel */
int nl_request(int protocol, struct nlmsghdr *h);
/* Whether the error only means that the object does not exist, or that IPv6 is
 * not supported.
 */
bool nl_absent(int err, int family);

/* Dump all objects of a type, RTM_GET*. If a dump is interrupted by a change,
 * it is repeated.
 */
void nl_dump(int type, void (*each)(struct nlmsghdr *h));
/* Subscribe to groups, a list of RTNLGRP_* terminated by 0. lost() is called
 * when the receive buffer has overrun.
 */
void nl_watch(const int *groups, void (*each)(struct nlmsghdr *h),
	      void (*lost)(void));

/* Link layer of an interface type ARPHRD_*: UPLINK_ETHER, UPLINK_IP for none,
 * or 0 if it is not supported.
 */
__u8 nl_framing(unsigned short type);

/* Probe a neighbour with ARP or neighbour discovery, unless it is already
 * confirmed.
 */
void nl_ask_neighbour(const struct neighbour *who);

#endif
