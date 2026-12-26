/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NET_H
#define NET_H

#include "daemon.h"

/* the routing rule and the routes as they are to be */
extern struct load_info routing;

void net_remove_routing(const struct load_info *a);
void net_watch(void);
void net_addrs(void);
void net_links(void);
bool net_repair(void);

#endif
