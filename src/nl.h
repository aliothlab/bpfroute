/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Requests to the kernel by netlink, for whoever sets or asks something there. */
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

/* seconds until what has failed is tried again */
#define NET_RETRY 5

/* A request with room for its attributes, like struct libbpf_nla_req. */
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
/* 0 or what the kernel had against it */
int nl_request(int protocol, struct nlmsghdr *h);
/* Whether that says only that there was nothing to do, or that this kernel does
 * without IPv6.
 */
bool nl_absent(int err, int family);

/* Everything of one kind that is there, RTM_GET*. A list that changed while the
 * kernel sent it is asked for again.
 */
void nl_dump(int type, void (*each)(struct nlmsghdr *h));
/* Every change from now on in the groups, RTNLGRP_*, the last of which is 0. lost:
 * there were more than the kernel could keep.
 */
void nl_watch(const int *groups, void (*each)(struct nlmsghdr *h),
	      void (*lost)(void));

/* How a packet leaves an interface of this type, ARPHRD_*: behind an Ethernet
 * header, as it is, or 0: in some other way that is not known here.
 */
__u8 nl_framing(unsigned short type);

/* The kernel asks a neighbour whether it is there, by ARP or neighbour discovery,
 * unless it heard from it just now.
 */
void nl_ask_neighbour(const struct neighbour *who);

#endif
