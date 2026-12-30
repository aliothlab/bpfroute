/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Policy routing rule and routes that deliver marked packets locally, where
 * sk_lookup assigns them to a proxy. See routing.c.
 */
#ifndef ROUTING_H
#define ROUTING_H

#include <stdbool.h>
#include <linux/netlink.h>
#include <linux/types.h>

/* rule and routes of a configuration, unused if table is 0 */
struct routing {
	__u32 mark;
	__u32 priority;
	__u32 table;
};

/* Set the policy routing to maintain, and the mask for the mark. */
void routing_set(const struct routing *now, __u32 mask);
/* whether there is any */
bool routing_wanted(void);

/* Add the rule and routes, and restore them if they are removed. */
void routing_start(void);
/* remove that of a previous configuration */
void routing_remove(const struct routing *a);

/* handle an rtnetlink notification */
void routing_noted(struct nlmsghdr *h);
/* call when rtnetlink notifications were lost or lo has changed */
void routing_lost(void);

#endif
