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

/* Probe a neighbour with ARP or neighbour discovery, unless it is already
 * confirmed.
 */
void nl_ask_neighbour(const struct neighbour *who);

#endif
