/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Interfaces, addresses and policy routing of this host, see net.c. */
#ifndef NET_H
#define NET_H

#include "state.h"

/* set the policy routing to maintain */
void net_set_routing(const struct routing *now);

/* remove that of a previous configuration */
void net_remove_routing(const struct routing *a);
/* Handle future changes, and restore what is removed by others. */
void net_watch(void);
/* read the current addresses, and attach the programs to existing interfaces */
void net_addrs(void);
void net_links(void);

#endif
