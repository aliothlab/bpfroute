// SPDX-License-Identifier: GPL-2.0-or-later
/* Interfaces and addresses of this host, see netstate.h. */
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include "address.h"
#include "netstate.h"
#include "nl.h"
#include "lib/array.h"

static void begin_links(void *ctx)
{
	((struct netstate *)ctx)->nlinks = 0;
}

/* name in a link message, or NULL */
static const char *link_name(struct nlmsghdr *h)
{
	struct ifinfomsg *m = NLMSG_DATA(h);
	int len = IFLA_PAYLOAD(h);
	struct rtattr *a;

	for (a = IFLA_RTA(m); RTA_OK(a, len); a = RTA_NEXT(a, len))
		if (a->rta_type == IFLA_IFNAME)
			return RTA_DATA(a);
	return NULL;
}

static void on_link(void *ctx, struct nlmsghdr *h)
{
	struct ifinfomsg *m = NLMSG_DATA(h);
	const char *name = link_name(h);
	struct netstate *s = ctx;
	struct net_link *l;

	if (h->nlmsg_type != RTM_NEWLINK || !name)
		return;
	l = array_push(s->links, s->nlinks);
	*l = (struct net_link){ .index = m->ifi_index,
				.flags = m->ifi_flags,
				.type = m->ifi_type };
	snprintf(l->name, sizeof(l->name), "%s", name);
}

static void begin_addrs(void *ctx)
{
	((struct netstate *)ctx)->naddrs = 0;
}

/* Tentative addresses are skipped, because another host may be using them. */
static void on_addr(void *ctx, struct nlmsghdr *h)
{
	struct ifaddrmsg *m = NLMSG_DATA(h);
	struct net_addr is = { .len = m->ifa_prefixlen, .index = m->ifa_index };
	int len = IFA_PAYLOAD(h);
	struct netstate *s = ctx;
	struct rtattr *a;

	if (h->nlmsg_type != RTM_NEWADDR ||
	    (m->ifa_family != AF_INET && m->ifa_family != AF_INET6) ||
	    (m->ifa_flags & (IFA_F_TENTATIVE | IFA_F_OPTIMISTIC)) ==
		    IFA_F_TENTATIVE)
		return;
	for (a = IFA_RTA(m); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type == IFA_ADDRESS)
			nl_read_ip(&is.to, m->ifa_family, a);
		else if (a->rta_type == IFA_LOCAL)
			nl_read_ip(&is.ip, m->ifa_family, a);
		else if (a->rta_type == IFA_BROADCAST)
			nl_read_ip(&is.broadcast, m->ifa_family, a);
	}
	if (is_zero(&is.ip))
		is.ip = is.to;
	else if (is_zero(&is.to))
		is.to = is.ip;
	if (!is_zero(&is.ip))
		*array_push(s->addrs, s->naddrs) = is;
}

bool netstate_read(struct netstate *s)
{
	struct {
		struct nlmsghdr h;
		struct ifinfomsg m;
	} get_links = {
		.h = { .nlmsg_len = sizeof(get_links),
		       .nlmsg_type = RTM_GETLINK },
	};
	struct {
		struct nlmsghdr h;
		struct ifaddrmsg m;
	} get_addrs = {
		.h = { .nlmsg_len = sizeof(get_addrs),
		       .nlmsg_type = RTM_GETADDR },
	};

	return nl_walk(NETLINK_ROUTE, &get_links.h,
		       &(struct nl_walker){ begin_links, on_link, s }) &&
	       nl_walk(NETLINK_ROUTE, &get_addrs.h,
		       &(struct nl_walker){ begin_addrs, on_addr, s });
}

const struct net_link *netstate_link(const struct netstate *s, __u32 index)
{
	size_t i;

	for (i = 0; i < s->nlinks; i++)
		if (s->links[i].index == index)
			return &s->links[i];
	return NULL;
}

const struct net_link *netstate_link_named(const struct netstate *s,
					   const char *name)
{
	size_t i;

	for (i = 0; i < s->nlinks; i++)
		if (!strcmp(s->links[i].name, name))
			return &s->links[i];
	return NULL;
}

struct ip netstate_address(const struct netstate *s, __u32 index, int family)
{
	const struct net_addr *a = s->addrs;
	size_t i;

	for (i = 0; i < s->naddrs; i++, a++)
		if (a->index == index && ip_family(&a->ip) == family &&
		    !is_link_local(&a->ip))
			return a->ip;
	return (struct ip){};
}
