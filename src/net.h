/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef NET_H
#define NET_H

#include "bpf/config.h"
#include "state.h"

/* seconds until what has failed is tried again */
#define NET_RETRY 5

/* the routing rule and the routes as they are to be */
extern struct routing routing;

/* A line about an interface, like netdev_info() in the kernel. */
#define iface_log(level, name, fmt, ...) \
	log_line(level, pr_fmt("%s: " fmt), name, ##__VA_ARGS__)

void net_remove_routing(const struct routing *a);
void net_watch(void);
void net_addrs(void);
void net_links(void);
bool net_repair(void);
void net_ask(const struct neighbour *who);

struct nlmsghdr;

int nl_open(int protocol, __u32 groups);
void nl_put(struct nlmsghdr *h, int type, const void *data, size_t len);
/* 0 or what the kernel had against it */
int nl_request(int protocol, struct nlmsghdr *h);
/* Whether that says only that there was nothing to do, or that this kernel does
 * without IPv6.
 */
bool nl_absent(int err, int family);

#endif
