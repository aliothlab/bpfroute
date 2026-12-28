// SPDX-License-Identifier: GPL-2.0-or-later
/* The routing rule and its routes, which are restored if others remove them: see
 * routing.h.
 */
#define pr_fmt(...) "net: " __VA_ARGS__
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/fib_rules.h>
#include <linux/rtnetlink.h>
#include "map.h"
#include "nl.h"
#include "routing.h"
#include "lib/log.h"
#include "lib/loop.h"

static struct routing routing;
static __u32 routing_mask;
static void restore(struct timer *t);
static struct timers retries = { .ms = NET_RETRY * 1000, .fire = restore };
/* once, when all has been read that there is to read */
static struct timers settled = { .ms = 0, .fire = restore };
static struct timer again, lost;
static bool failed;

/* The rule and the routes that hand a marked packet to this host, where
 * sk_lookup gives it to a proxy. Their protocol is kernel: systemd-networkd
 * removes the rules and routes of others, but not those.
 */
static int change_rule(int type, int family, const struct routing *a)
{
	struct nl_req req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.rule)),
		       .nlmsg_type = type,
		       .nlmsg_flags = type == RTM_NEWRULE ?
					      NLM_F_CREATE | NLM_F_EXCL :
					      0 },
		.rule = { .family = family, .action = FR_ACT_TO_TBL },
	};
	__u8 protocol = RTPROT_KERNEL;

	nl_put(&req, FRA_PRIORITY, &a->priority, sizeof(__u32));
	nl_put(&req, FRA_FWMARK, &a->mark, sizeof(__u32));
	nl_put(&req, FRA_FWMASK, &routing_mask, sizeof(__u32));
	nl_put(&req, FRA_TABLE, &a->table, sizeof(__u32));
	nl_put(&req, FRA_PROTOCOL, &protocol, sizeof(protocol));
	return nl_request(NETLINK_ROUTE, &req.h);
}

static int change_route(int type, int family, const struct routing *a)
{
	struct nl_req req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.route)),
		       .nlmsg_type = type,
		       .nlmsg_flags = type == RTM_NEWROUTE ?
					      NLM_F_CREATE | NLM_F_EXCL :
					      0 },
		.route = { .rtm_family = family,
			   .rtm_protocol = RTPROT_KERNEL,
			   .rtm_scope = RT_SCOPE_HOST,
			   .rtm_type = RTN_LOCAL },
	};

	nl_put(&req, RTA_TABLE, &a->table, sizeof(__u32));
	nl_put(&req, RTA_OIF, &(__u32){ LOOPBACK_IFINDEX }, sizeof(__u32));
	return nl_request(NETLINK_ROUTE, &req.h);
}

/* Asks for one thing and says what became of it, in the words of ip(8). */
static bool change_routing(int type, int family, const struct routing *a)
{
	bool is_rule = type == RTM_NEWRULE || type == RTM_DELRULE;
	bool add = type == RTM_NEWRULE || type == RTM_NEWROUTE;
	const char *ip = family == AF_INET ? "IPv4" : "IPv6";
	int err = is_rule ? change_rule(type, family, a) :
			    change_route(type, family, a);
	char what[96];

	if (is_rule)
		snprintf(what, sizeof(what),
			 "rule priority %u fwmark %#x lookup %u", a->priority,
			 a->mark, a->table);
	else
		snprintf(what, sizeof(what),
			 "route local default dev lo table %u", a->table);
	if (nl_absent(err, family)) {
		pr_debug("%s %s: %s", ip, what, strerror(err));
		return true;
	}
	if (err && add) {
		log_line(
			failed ? LOG_DEBUG : LOG_WARNING,
			pr_fmt("%s %s: failed to add: %s, retrying every %d s"),
			ip, what, strerror(err), NET_RETRY);
		return false;
	}
	if (err) {
		pr_warn("%s %s: failed to remove: %s", ip, what, strerror(err));
		return false;
	}
	if (starting || !add)
		pr_info("%s %s: %s", ip, what, add ? "added" : "removed");
	else
		pr_ratelimited(LOG_NOTICE, "%s %s: was removed, restored", ip,
			       what);
	return true;
}

void routing_set(const struct routing *now, __u32 mask)
{
	routing = *now;
	routing_mask = mask;
}

bool routing_wanted(void)
{
	return routing.table;
}

static void ensure_routing(void)
{
	static const int families[] = { AF_INET, AF_INET6 };
	bool ok = true;
	unsigned int i;

	if (!routing.table)
		return;
	for (i = 0; i < 2; i++)
		ok &= change_routing(RTM_NEWRULE, families[i], &routing) &&
		      change_routing(RTM_NEWROUTE, families[i], &routing);
	if (!ok)
		timer_set(&retries, &again);
	failed = !ok;
}

/* The routes stay if what is to be has them in the same table. */
void routing_remove(const struct routing *a)
{
	static const int families[] = { AF_INET, AF_INET6 };
	unsigned int i;

	if (!a->table)
		return;
	for (i = 0; i < 2; i++) {
		change_routing(RTM_DELRULE, families[i], a);
		if (a->table != routing.table)
			change_routing(RTM_DELROUTE, families[i], a);
	}
}

static void on_rule(struct nlmsghdr *h)
{
	struct fib_rule_hdr *r = NLMSG_DATA(h);
	int len = h->nlmsg_len - NLMSG_LENGTH(sizeof(*r));
	struct rtattr *a = (void *)((char *)r + NLMSG_ALIGN(sizeof(*r)));
	__u32 priority = 0, mark = 0;

	for (; RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type == FRA_PRIORITY)
			memcpy(&priority, RTA_DATA(a), sizeof(priority));
		else if (a->rta_type == FRA_FWMARK)
			memcpy(&mark, RTA_DATA(a), sizeof(mark));
	}
	if (priority == routing.priority && mark == routing.mark)
		timer_set(&settled, &lost);
}

static void on_route(struct nlmsghdr *h)
{
	struct rtmsg *r = NLMSG_DATA(h);
	int len = RTM_PAYLOAD(h);
	__u32 table = r->rtm_table;
	struct rtattr *a;

	for (a = RTM_RTA(r); RTA_OK(a, len); a = RTA_NEXT(a, len))
		if (a->rta_type == RTA_TABLE)
			memcpy(&table, RTA_DATA(a), sizeof(table));
	if (table == routing.table)
		timer_set(&settled, &lost);
}

void routing_noted(struct nlmsghdr *h)
{
	switch (h->nlmsg_type) {
	case RTM_DELRULE:
		on_rule(h);
		break;
	case RTM_DELROUTE:
		on_route(h);
		break;
	default:
		break;
	}
}

void routing_lost(void)
{
	timer_set(&settled, &lost);
}

static void restore(struct timer *t)
{
	(void)t;
	ensure_routing();
}

void routing_start(void)
{
	timers_add(&retries);
	timers_add(&settled);
	ensure_routing();
}
