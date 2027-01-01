// SPDX-License-Identifier: GPL-2.0-or-later
/* Interfaces, addresses and policy routing of this host.
 *
 * rtnetlink notifications are not processed individually. Any relevant change
 * causes the complete state to be read and compared with the desired one, so
 * lost or reordered notifications do no harm.
 */
#define pr_fmt(...) "net: " __VA_ARGS__
#include <errno.h>
#include <string.h>
#include <net/if.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include "address.h"
#include "addrs.h"
#include "exits.h"
#include "ifaces.h"
#include "marked.h"
#include "net.h"
#include "netstate.h"
#include "nl.h"
#include "routing.h"
#include "lib/log.h"
#include "lib/loop.h"

static struct routing current, previous;
static struct netstate state;
static bool attaching;
static void update(struct timer *t);
/* runs once after all pending notifications have been read */
static struct timers changed = { .ms = 0, .fire = update };
static struct timers retries = { .ms = NET_RETRY * 1000, .fire = update };
static struct timer change, again;

/* Deliver everything in the table to this host, where sk_lookup assigns it to a
 * proxy. from is the source address for connections that have not chosen one.
 * Without it, IPv4 would use the destination address, see
 * ip_route_output_key_hash_rcu(). The metric distinguishes the routes, and that
 * of lo is the lowest.
 */
static void add_local_route(struct policy *want, int family,
			    const struct net_link *l, const struct ip *from)
{
	const bool lo = l->index == LOOPBACK_IFINDEX;
	const struct ip any = {};

	policy_add_route(want,
			 &(struct ip_route){
				 .table = current.paths[PROXY_PATH].table,
				 .family = family,
				 .type = RTN_LOCAL,
				 .scope = family == AF_INET ? RT_SCOPE_HOST :
							      RT_SCOPE_UNIVERSE,
				 .metric = l->index,
				 .index = l->index,
				 .from = lo || is_v4(from) ? *from : any });
}

/* Connections that are bound to an interface only use routes through it. */
static void add_local_routes(struct policy *want, int family)
{
	const struct net_link *l = state.links;
	struct ip from;
	size_t i;

	for (i = 0; i < state.nlinks; i++, l++) {
		from = netstate_address(&state, l->index, family);
		if (l->index == LOOPBACK_IFINDEX ||
		    (l->flags & IFF_UP && !is_zero(&from)))
			add_local_route(want, family, l, &from);
	}
}

static void add_proxy_policy(struct policy *want)
{
	static const int families[] = { AF_INET, AF_INET6 };
	const struct path *p = &current.paths[PROXY_PATH];
	int i;

	for (i = 0; p->mark && i < 2; i++) {
		policy_add_rule(want,
				&(struct ip_rule){ .family = families[i],
						   .priority = current.priority,
						   .mark = p->mark,
						   .table = p->table });
		add_local_routes(want, families[i]);
	}
}

static bool update_policy(void)
{
	static struct policy want;
	bool ok;

	want.nrules = 0;
	want.nroutes = 0;
	add_proxy_policy(&want);
	ok = exits_add_policy(&want, &state);
	return routing_apply(&want) && ok;
}

/* An interface is withdrawn from the programs before, and announced after, the
 * policy is updated.
 */
static bool update_all(void)
{
	bool ok;

	if (!netstate_read(&state)) {
		pr_ratelimited(
			LOG_WARNING,
			"failed to read interfaces: %s, retrying every %d s",
			strerror(errno), NET_RETRY);
		return false;
	}
	ok = addrs_publish(&state);
	if (attaching)
		ok &= ifaces_attach(&state);
	ok &= exits_update(&state);
	ok &= update_policy();
	return exits_publish() && ok;
}

static void update(struct timer *t)
{
	(void)t;
	timer_stop(&changed, &change);
	timer_stop(&retries, &again);
	if (!update_all())
		timer_set(&retries, &again);
}

/* Messages of other families, such as AF_BRIDGE, are about a port. */
static bool on_link(struct nlmsghdr *h)
{
	const struct ifinfomsg *m = NLMSG_DATA(h);

	if (m->ifi_family != AF_UNSPEC)
		return false;
	if (h->nlmsg_type == RTM_DELLINK && attaching)
		ifaces_forget(m->ifi_index);
	return true;
}

/* whether the state has to be read again */
static bool is_relevant(struct nlmsghdr *h)
{
	switch (h->nlmsg_type) {
	case RTM_NEWLINK:
	case RTM_DELLINK:
		return on_link(h);
	case RTM_NEWADDR:
	case RTM_DELADDR:
		return true;
	default:
		return routing_lost(h) || exits_use_route(h);
	}
}

static void on_changes(struct watch *w, uint32_t events)
{
	/* maximum message size of netlink_dump() */
	static char buf[32768];
	struct sockaddr_nl from;
	socklen_t len = sizeof(from);
	struct nlmsghdr *h;
	ssize_t n;

	(void)events;
	n = recvfrom(w->fd, buf, sizeof(buf), MSG_DONTWAIT,
		     (struct sockaddr *)&from, &len);
	if (n < 0 && errno == ENOBUFS) {
		pr_ratelimited(
			LOG_NOTICE,
			"netlink receive buffer overrun, reading everything again");
		timer_set(&changed, &change);
		return;
	}
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	if (n <= 0)
		die("netlink: %s", strerror(errno));
	/* only the kernel */
	if (from.nl_pid)
		return;
	for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n))
		if (is_relevant(h))
			timer_set(&changed, &change);
}

static int open_notifications(bool routes)
{
	__u32 groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR;
	const int group = RTNLGRP_IPV6_RULE;
	int fd;

	if (routes)
		groups |= RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE |
			  RTMGRP_IPV4_RULE;
	fd = nl_open(NETLINK_ROUTE, groups);
	if (routes && setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
				 &group, sizeof(group)))
		die("netlink: %s", strerror(errno));
	return fd;
}

/* Close the sockets of paths that now does not contain. Without the rules, their
 * packets would take the route of the main table.
 */
static void close_sockets(const struct routing *was, const struct routing *now)
{
	const struct path *a = was->paths, *b = now->paths;
	int i;

	for (i = 0; i <= OUT_MAX; i++)
		if (a[i].mark &&
		    (!exits_same(&a[i], &b[i]) || a[i].gen != b[i].gen))
			marked_close(&a[i]);
}

void net_start(const struct routing *now, const struct routing *before)
{
	static struct watch changes = { .ready = on_changes };

	current = *now;
	previous = *before;
	routing_set(&current, &previous);
	exits_set(&current);
	timers_add(&changed);
	timers_add(&retries);
	changes.fd = open_notifications(current.priority);
	if (!watch_set(&changes, EPOLLIN))
		die("netlink: %s", strerror(errno));
	update(NULL);
}

void net_forget(const struct routing *gone)
{
	routing_forget(gone);
}

void net_attach(void)
{
	attaching = true;
	update(NULL);
	ifaces_await(&state);
}

void net_replaced(void)
{
	const struct routing was = previous;

	close_sockets(&was, &current);
	previous = (struct routing){};
	routing_set(&current, &previous);
	routing_forget(&was);
	timer_set(&changed, &change);
}

void net_stop(const struct routing *now, const struct routing *before)
{
	const struct routing none = {};

	exits_set(now);
	exits_withdraw();
	close_sockets(now, &none);
	routing_set(&none, &none);
	routing_forget(now);
	routing_forget(before);
}
