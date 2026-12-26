/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NET_H
#define NET_H

#include "daemon.h"

/* the routing rule and the routes as they are to be */
extern struct about routing;

void remove_routing(const struct about *a);
void net_watch(void);
void net_addrs(void);
void net_links(void);
bool net_mend(void);

#endif
