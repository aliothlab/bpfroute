/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Policy routing rules and routes, see routing.c. */
#ifndef ROUTING_H
#define ROUTING_H

#include <stdbool.h>
#include <stddef.h>
#include <linux/netlink.h>
#include "state.h"

#define METRICS_MAX 128

/* len and family are 0 if it matches any address */
struct prefix {
	struct ip ip;
	__u32 len;
	__u32 family;
};

/* A policy routing rule: source, destination and mark. Zero matches anything.
 */
struct ip_rule {
	__u32 family;
	__u32 priority;
	__u32 mark;
	__u32 table;
	struct prefix from;
	struct prefix to;
};

/* via: address family of the gateway, or 0. index is 0 for unreachable. */
struct ip_route {
	__u32 table;
	__u32 family;
	__u32 type;
	__u32 scope;
	__u32 metric;
	__u32 onlink;
	__u32 index;
	__u32 via;
	struct prefix to;
	struct ip router;
	struct ip from;
	__u32 nmetrics;
	__u8 metrics[METRICS_MAX];
};

/* rules and routes, either existing or desired */
struct policy {
	struct ip_rule *rules;
	struct ip_route *routes;
	size_t nrules, nroutes;
};

void policy_add_rule(struct policy *p, const struct ip_rule *r);
void policy_add_route(struct policy *p, const struct ip_route *r);
bool policy_has_rule(const struct policy *p, const struct ip_rule *r);

/* Add the unicast routes of a table that use an interface. */
bool routing_read(struct policy *p, int family, __u32 table, __u32 index);

/* Set the configuration, and the previous one while its programs are attached.
 * Nothing that belongs to it is removed. All zeros if there is none.
 */
void routing_set(const struct routing *now, const struct routing *before);
/* Add what is missing, and remove everything else from the tables of the
 * configuration. Returns false if it has to be tried again.
 */
bool routing_apply(const struct policy *want);
/* Remove what belongs to gone, but not to the configurations that are set. */
void routing_forget(const struct routing *gone);
/* whether a notification means that a rule or route was removed by others */
bool routing_lost(struct nlmsghdr *h);

const char *family_name(int family);

#endif
