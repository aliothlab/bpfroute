/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef NET_H
#define NET_H

#include "bpf/abi.h"
#include "state.h"

/* the routing rule and the routes as they are to be */
extern struct routing routing;

void net_remove_routing(const struct routing *a);
void net_watch(void);
void net_addrs(void);
void net_links(void);
bool net_repair(void);
bool net_in_lan(const char *name);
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
