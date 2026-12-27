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
void net_ask(const struct neighbour *who);

#endif
