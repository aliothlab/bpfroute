/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The rule and the routes that hand a marked packet to this host, where sk_lookup
 * gives it to a proxy: see routing.c.
 */
#ifndef ROUTING_H
#define ROUTING_H

#include <stdbool.h>
#include <linux/netlink.h>
#include <linux/types.h>

/* of a configuration, none if table is 0 */
struct routing {
	__u32 mark;
	__u32 priority;
	__u32 table;
};

/* How it is to be from now on, and which bits of a mark count. */
void routing_set(const struct routing *now, __u32 mask);
/* whether there is to be one */
bool routing_wanted(void);

/* From now on it is there, and what others remove is restored. */
void routing_start(void);
/* remove that of a previous configuration */
void routing_remove(const struct routing *a);

/* handle an rtnetlink notification */
void routing_noted(struct nlmsghdr *h);
/* some of what rtnetlink told is lost, or lo has changed, which has the routes */
void routing_lost(void);

#endif
