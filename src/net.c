// SPDX-License-Identifier: GPL-2.0-or-later
/* The interfaces and their addresses, as rtnetlink tells of them: programs are
 * attached to what appears. The rule and the routes that others may remove are
 * in routing.c, those of an outbound in exits.c.
 */
#define pr_fmt(...) "net: " __VA_ARGS__
#include <errno.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "address.h"
#include "addrs.h"
#include "conf.h"
#include "exits.h"
#include "link.h"
#include "map.h"
#include "net.h"
#include "nl.h"
#include "publish.h"
#include "routing.h"
#include "lib/log.h"
#include "lib/loop.h"

#define MAX_IFACES 256

/* A line about an interface, like netdev_info() in the kernel. */
#define iface_log(level, name, ...) \
	log_object(level, pr_fmt(""), name, __VA_ARGS__)

enum {
	WARNED_FAILED = 1,
	WARNED_UNFIT = 2,
	WARNED_UNKNOWN = 4,
	WARNED_FULL = 8
};

struct iface {
	__u32 index;
	bool seen;
	bool lan;
	char name[IF_NAMESIZE];
	__u64 bits;
	struct dev_addrs addrs;
};

/* what has been said about an interface that is not in use */
struct told {
	__u32 index;
	unsigned int what;
};

static struct told told[MAX_IFACES];
static struct iface ifaces[MAX_IFACES];
static void retry(struct timer *t);
static struct timers retries = { .ms = NET_RETRY * 1000, .fire = retry };
static struct timer again;
static void on_netlink(struct nlmsghdr *h);

static struct iface *find_iface(__u32 index)
{
	int i;

	for (i = 0; i < MAX_IFACES; i++)
		if (ifaces[i].index == index)
			return &ifaces[i];
	return NULL;
}

/* Whether this is the first time to say so since the interface appeared, or
 * since it was last in use.
 */
static bool warn_once(__u32 index, unsigned int what)
{
	struct told *t, *free = NULL;

	for (t = told; t < told + MAX_IFACES; t++) {
		if (t->index == index)
			break;
		if (!t->index && !free)
			free = t;
	}
	if (t == told + MAX_IFACES) {
		if (!free)
			return true;
		t = free;
		t->index = index;
	}
	if (t->what & what)
		return false;
	t->what |= what;
	return true;
}

static void clear_warned(__u32 index)
{
	struct told *t;

	for (t = told; t < told + MAX_IFACES; t++)
		if (t->index == index)
			memset(t, 0, sizeof(*t));
}

static void drop_lan_links(__u32 index)
{
	link_detach("lan_ingress_%u", index);
	link_detach("lan_egress_%u", index);
}

static void leave_lan(__u32 index)
{
	unpublish(bpf_map__fd(skel->maps.by_iif), &index);
	drop_lan_links(index);
}

/* Without its entries an interface carries nothing that needs the programs on
 * it, whether they are still attached or not.
 */
static void forget_iface(struct iface *ifc)
{
	unpublish(bpf_map__fd(skel->maps.uplinks), &ifc->index);
	unpublish(bpf_map__fd(skel->maps.by_iif), &ifc->index);
	unpublish(bpf_map__fd(skel->maps.dev_addrs), &ifc->index);
	memset(ifc, 0, sizeof(*ifc));
}

static void drop_iface(struct iface *ifc)
{
	link_detach("uplink_egress_%u", ifc->index);
	drop_lan_links(ifc->index);
	forget_iface(ifc);
}

/* The name that a message about a link has, or NULL. */
static const char *link_name(struct nlmsghdr *h)
{
	struct ifinfomsg *m = NLMSG_DATA(h);
	int len = IFLA_PAYLOAD(h);
	const char *name = NULL;
	struct rtattr *a;

	for (a = IFLA_RTA(m); RTA_OK(a, len); a = RTA_NEXT(a, len))
		if (a->rta_type == IFLA_IFNAME)
			name = RTA_DATA(a);
	return name;
}

static void remove_iface(struct iface *ifc)
{
	iface_log(LOG_INFO, ifc->name, "removed");
	drop_iface(ifc);
}

/* Its links go even if it was not in use: what is there is of another one that had
 * the number.
 */
static void on_link_gone(const struct ifinfomsg *m, struct iface *ifc)
{
	if (ifc)
		remove_iface(ifc);
	link_detach("uplink_egress_%d", m->ifi_index);
	drop_lan_links(m->ifi_index);
	clear_warned(m->ifi_index);
}

/* Whether the programs know packets as this interface has them. */
static bool usable(const struct ifinfomsg *m, const char *name, __u32 how)
{
	if (how != UPLINK_ETHER && conf_in_lan(conf, name) &&
	    warn_once(m->ifi_index, WARNED_UNFIT))
		iface_log(
			LOG_WARNING, name,
			"in lan but not an Ethernet device, not routing its traffic");
	if (!how && m->ifi_type != ARPHRD_LOOPBACK &&
	    warn_once(m->ifi_index, WARNED_UNKNOWN))
		iface_log(LOG_INFO, name, "unsupported link type %u, ignoring",
			  m->ifi_type);
	return how;
}

static struct iface *place_iface(const struct ifinfomsg *m, const char *name)
{
	struct iface *ifc = find_iface(0);

	if (!ifc && warn_once(m->ifi_index, WARNED_FULL))
		iface_log(LOG_WARNING, name,
			  "more than %d interfaces, ignoring", MAX_IFACES);
	return ifc;
}

static bool attach_iface(struct iface *ifc, __u32 how)
{
	bool ok = map_publish(skel->maps.dev_addrs, &ifc->index, &ifc->addrs);

	if (ifc->lan)
		ok = ok &&
		     map_set(skel->maps.by_iif, &ifc->index, &ifc->bits) &&
		     link_attach(skel->progs.lan_ingress, AT_TCX, ifc->index,
				 "lan_ingress_%u", ifc->index) &&
		     link_attach(skel->progs.lan_egress, AT_TCX, ifc->index,
				 "lan_egress_%u", ifc->index);
	else
		leave_lan(ifc->index);
	return ok &&
	       link_attach(skel->progs.uplink_egress, AT_TCX, ifc->index,
			   "uplink_egress_%u", ifc->index) &&
	       map_set(skel->maps.uplinks, &ifc->index, &how);
}

/* An interface that is new, or has another name now. */
static void use_iface(struct iface *ifc, const struct ifinfomsg *m,
		      const char *name)
{
	__u32 how = nl_framing(m->ifi_type);
	int err;

	ifc->index = m->ifi_index;
	ifc->seen = true;
	snprintf(ifc->name, sizeof(ifc->name), "%s", name);
	ifc->bits = conf_ifname_bits(conf, name);
	ifc->lan = how == UPLINK_ETHER && conf_in_lan(conf, name);
	nl_dump(RTM_GETADDR, on_netlink);
	if (attach_iface(ifc, how)) {
		iface_log(LOG_INFO, name, "attached as %s",
			  ifc->lan	   ? "LAN interface" :
			  how == UPLINK_IP ? "layer 3 uplink" :
					     "uplink");
		clear_warned(m->ifi_index);
		return;
	}
	err = errno;
	forget_iface(ifc);
	timer_set(&retries, &again);
	iface_log(warn_once(m->ifi_index, WARNED_FAILED) ? LOG_WARNING :
							   LOG_DEBUG,
		  name, "failed to attach: %s, retrying every %d s",
		  strerror(err), NET_RETRY);
}

static void on_link(struct nlmsghdr *h)
{
	struct ifinfomsg *m = NLMSG_DATA(h);
	struct iface *ifc = find_iface(m->ifi_index);
	const char *name = link_name(h);

	if (m->ifi_family != AF_UNSPEC)
		return;
	if (m->ifi_index == LOOPBACK_IFINDEX && !(h->nlmsg_flags & NLM_F_MULTI))
		routing_lost();
	if (h->nlmsg_type == RTM_DELLINK) {
		on_link_gone(m, ifc);
		return;
	}
	if (!name) {
		if (ifc)
			remove_iface(ifc);
		return;
	}
	/* It stays as it is until it is changed below: without its entries the
	 * packets of a LAN host would pass undecided.
	 */
	if (ifc) {
		ifc->seen = true;
		if (!strcmp(name, ifc->name))
			return;
		iface_log(LOG_INFO, name, "renamed from %s", ifc->name);
	}
	if (!usable(m, name, nl_framing(m->ifi_type)))
		return;
	if (!ifc)
		ifc = place_iface(m, name);
	if (ifc)
		use_iface(ifc, m, name);
}

static void resync_links(void)
{
	int i;

	for (i = 0; i < MAX_IFACES; i++)
		ifaces[i].seen = false;
	nl_dump(RTM_GETLINK, on_netlink);
	for (i = 0; i < MAX_IFACES; i++)
		if (ifaces[i].index && !ifaces[i].seen) {
			iface_log(LOG_INFO, ifaces[i].name, "removed");
			drop_iface(&ifaces[i]);
		}
}

static void on_addr_gone(struct iface *ifc)
{
	if (ifc)
		memset(&ifc->addrs, 0, sizeof(ifc->addrs));
	addrs_read(on_netlink);
	if (ifc)
		map_publish(skel->maps.dev_addrs, &ifc->index, &ifc->addrs);
}

/* Which of the addresses of an interface it is, NULL for one of 169.254.0.0/16. */
static struct ip *kind_of(struct dev_addrs *addrs, const struct ip *ip)
{
	if (!is_v4(ip))
		return (ntohl(ip->a[0]) >> 22) == 0x3fa ? &addrs->link :
							  &addrs->v6;
	return (ntohl(ip->a[3]) >> 16) == 0xa9fe ? NULL : &addrs->v4;
}

static void on_addr(struct nlmsghdr *h)
{
	struct ifaddrmsg *m = NLMSG_DATA(h);
	struct iface *ifc = find_iface(m->ifa_index);
	struct ip ip, *own;

	if (h->nlmsg_type == RTM_DELADDR) {
		on_addr_gone(ifc);
		return;
	}
	if (!addrs_note(h, &ip) || !ifc)
		return;
	own = kind_of(&ifc->addrs, &ip);
	if (!own || !is_zero(own))
		return;
	*own = ip;
	map_publish(skel->maps.dev_addrs, &ifc->index, &ifc->addrs);
}

static void on_netlink(struct nlmsghdr *h)
{
	if (!(h->nlmsg_flags & NLM_F_MULTI))
		exits_noted(h);
	routing_noted(h);
	switch (h->nlmsg_type) {
	case RTM_NEWLINK:
	case RTM_DELLINK:
		on_link(h);
		break;
	case RTM_NEWADDR:
	case RTM_DELADDR:
		on_addr(h);
		break;
	default:
		break;
	}
}

/* what rtnetlink told is lost, some of it */
static void on_lost(void)
{
	addrs_read(on_netlink);
	resync_links();
	routing_lost();
	exits_lost();
}

void net_watch(void)
{
	static const int groups[] = { RTNLGRP_LINK,	   RTNLGRP_IPV4_IFADDR,
				      RTNLGRP_IPV6_IFADDR, RTNLGRP_IPV4_ROUTE,
				      RTNLGRP_IPV6_ROUTE,  RTNLGRP_IPV4_RULE,
				      RTNLGRP_IPV6_RULE,   0 };
	static const int no_routes[] = { RTNLGRP_LINK, RTNLGRP_IPV4_IFADDR,
					 RTNLGRP_IPV6_IFADDR, 0 };

	timers_add(&retries);
	nl_watch(routing_wanted() || exits_any() ? groups : no_routes, on_netlink,
		 on_lost);
	routing_start();
	exits_start();
}

void net_addrs(void)
{
	nl_dump(RTM_GETADDR, on_netlink);
}

static void await_link(const struct if_nameindex *links, const char *pattern)
{
	for (; links->if_index; links++)
		if (conf_ifname_matches(pattern, links->if_name))
			return;
	iface_log(LOG_INFO, pattern, "not present, waiting for it");
}

void net_links(void)
{
	struct if_nameindex *links;
	size_t i;

	nl_dump(RTM_GETLINK, on_netlink);
	links = if_nameindex();
	if (!links)
		return; /* nothing depends on what is said here */
	for (i = 0; i < conf->nlans; i++)
		await_link(links, conf->lans[i]);
	for (i = 0; i < OUT_MAX; i++)
		if (conf->outs[i].oifname[0])
			await_link(links, conf->outs[i].oifname);
	if_freenameindex(links);
}

static void retry(struct timer *t)
{
	(void)t;
	resync_links();
}
