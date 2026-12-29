/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The interfaces, the addresses and the routing of this host: see net.c. */
#ifndef NET_H
#define NET_H

#include "state.h"

/* the routing rule and the routes as they are to be from now on */
void net_set_routing(const struct routing *now);

/* those of a configuration before */
void net_remove_routing(const struct routing *a);
/* From now on what changes is seen to, and what others remove is restored. */
void net_watch(void);
/* what is there now: the addresses, and the interfaces with the programs on them */
void net_addrs(void);
void net_links(void);

#endif
