/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Netlink requests. */
#ifndef NL_H
#define NL_H

#include <stdbool.h>
#include <stddef.h>
#include <linux/fib_rules.h>
#include <linux/inet_diag.h>
#include <linux/neighbour.h>
#include <linux/netfilter/nfnetlink.h>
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
		struct nfgenmsg nf;
		struct rtmsg route;
	};
	char attrs[256];
};

int nl_open(int protocol, __u32 groups);
void nl_put(struct nl_req *req, int type, const void *data, size_t len);
/* an address in the size of its family */
void nl_put_ip(struct nl_req *req, int type, const struct ip *ip);
void nl_copy_ip(struct ip *ip, int family, const void *data);
void nl_read_ip(struct ip *ip, int family, const struct rtattr *a);
/* Begin an attribute that contains the following ones. nl_nest_end() takes the
 * return value.
 */
size_t nl_nest(struct nl_req *req, int type);
void nl_nest_end(struct nl_req *req, size_t nest);
/* returns 0 or the error code of the kernel, such as ENOENT */
int nl_request(int protocol, struct nlmsghdr *h);
/* What to do with the messages of a dump. begin() is optional. */
struct nl_walker {
	void (*begin)(void *ctx);
	void (*each)(void *ctx, struct nlmsghdr *h);
	void *ctx;
};

/* Request a dump. If it changes while being read, the request is repeated, so
 * begin() must reset the result. Returns false on error.
 */
bool nl_walk(int protocol, struct nlmsghdr *req, const struct nl_walker *w);
/* Close a socket of any process. The peer of a TCP connection receives a RST. */
int nl_close_socket(int family, int protocol,
		    const struct inet_diag_sockid *id);
/* Whether the error only means that the object does not exist, or that IPv6 is
 * not supported.
 */
bool nl_absent(int err, int family);

/* Probe a neighbour with ARP or neighbour discovery, unless it is already
 * confirmed.
 */
void nl_ask_neighbour(const struct neighbour *who);

#endif
