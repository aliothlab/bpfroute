// SPDX-License-Identifier: GPL-2.0-or-later
/* The interfaces that lead to the network, by the names that the configuration
 * gives, come and go with the network. Each has the programs before anything of
 * an app leaves by it, or what was begun before that ends.
 */
#define pr_fmt(...) "net: " __VA_ARGS__
#include <string.h>
#include <arpa/inet.h>
#include <linux/if_arp.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include "addrs.h"
#include "conf.h"
#include "connections.h"
#include "link.h"
#include "map.h"
#include "net.h"
#include "nets.h"
#include "nl.h"
#include "publish.h"
#include "routing.h"
#include "bpf/android.h"
#include "lib/log.h"
#include "lib/loop.h"
#include "lib/strscpy.h"

#define IFACES_MAX 64

#define iface_log(level, name, ...) \
	log_object(level, pr_fmt(""), name, __VA_ARGS__)

/* told: what was said last of one that is not in use */
enum { TOLD_NOTHING, TOLD_OTHER, TOLD_TYPE, TOLD_FAILED };

static struct iface {
	__u32 index;
	char name[IF_NAMESIZE];
	bool attached;
	bool ether;
	bool seen;
	__u8 told;
} ifaces[IFACES_MAX];

static void (*on_change)(void);
static void on_netlink(struct nlmsghdr *h);
static void retry(struct timer *t);
static struct timers retries = { .ms = NET_RETRY * 1000, .fire = retry };
static struct timer again;

static bool is_uplink(const char *name)
{
	size_t i;

	for (i = 0; i < conf->nuplinks; i++)
		if (conf_ifname_matches(conf->uplinks[i], name))
			return true;
	return false;
}

/* The kernel gives an interface that is there no number that is taken. */
static struct iface *place(__u32 index)
{
	struct iface *i, *free = NULL;

	for (i = ifaces; i < ifaces + IFACES_MAX; i++) {
		if (i->index == index)
			return i;
		if (!i->index && !free)
			free = i;
	}
	return free;
}

/* The route of routing.c is one of lo, and a link-local address is looked for
 * on its own link alone. The kernel removes this one with the interface, and
 * whenever that goes down.
 */
void net_take_link_local(__u32 index, bool take)
{
	static const __u8 prefix[16] = { 0xfe, 0x80 };
	struct nl_req req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.route)),
		       .nlmsg_type = take ? RTM_NEWROUTE : RTM_DELROUTE,
		       .nlmsg_flags = take ? NLM_F_CREATE | NLM_F_EXCL : 0 },
		.route = { .rtm_family = AF_INET6,
			   .rtm_dst_len = 10,
			   .rtm_protocol = RTPROT_KERNEL,
			   .rtm_scope = RT_SCOPE_HOST,
			   .rtm_type = RTN_LOCAL },
	};
	int err;

	nl_put(&req, RTA_TABLE, &(__u32){ TABLE }, sizeof(__u32));
	nl_put(&req, RTA_DST, prefix, sizeof(prefix));
	nl_put(&req, RTA_OIF, &index, sizeof(index));
	err = nl_request(NETLINK_ROUTE, &req.h);
	/* without IPv6 on the link there is no such address either */
	if (err && !nl_absent(err, AF_INET6))
		pr_debug("interface %u: route local fe80::/10 table %u: %s",
			 index, TABLE, strerror(err));
}

static void take_link_local(void)
{
	struct iface *i;

	for (i = ifaces; i < ifaces + IFACES_MAX; i++)
		if (i->attached && i->ether)
			net_take_link_local(i->index, true);
}

static void drop(struct iface *i)
{
	link_detach("uplink_%u", i->index);
	unpublish(bpf_map__fd(skel->maps.uplinks), &i->index);
	if (i->attached)
		iface_log(LOG_INFO, i->name, "removed");
	i->attached = false;
}

/* Once for as long as nothing about it changes. */
static bool tell(struct iface *i, __u8 what)
{
	bool new = i->told != what;

	i->told = what;
	return new;
}

static void attach_uplink(struct iface *i, __u32 how)
{
	struct bpf_program *prog = how == UPLINK_ETHER ?
					   skel->progs.uplink_ether :
					   skel->progs.uplink_ip;

	/* settle() goes by the table */
	if (map_set(skel->maps.uplinks, &i->index, &how) &&
	    link_attach(prog, AT_TCX, i->index, "uplink_%u", i->index)) {
		i->attached = true;
		i->ether = how == UPLINK_ETHER;
		take_link_local();
		i->told = TOLD_NOTHING;
		iface_log(LOG_INFO, i->name, "attached as %s",
			  how == UPLINK_IP ? "layer 3 uplink" : "uplink");
		connections_settle();
		return;
	}
	iface_log(tell(i, TOLD_FAILED) ? LOG_WARNING : LOG_DEBUG, i->name,
		  "failed to attach: %s, retrying every %d s", strerror(errno),
		  NET_RETRY);
	unpublish(bpf_map__fd(skel->maps.uplinks), &i->index);
	timer_set(&retries, &again);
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

/* It has not been attached, or not by this name. */
static void use(struct iface *i, const struct ifinfomsg *m)
{
	const __u8 how = nl_framing(m->ifi_type);

	if (!is_uplink(i->name)) {
		if (m->ifi_flags & IFF_UP && tell(i, TOLD_OTHER))
			iface_log(LOG_INFO, i->name,
				  "not in uplink, not routing its traffic");
	} else if (!how) {
		if (tell(i, TOLD_TYPE))
			iface_log(
				LOG_WARNING, i->name,
				"unsupported link type %u, not routing its traffic",
				m->ifi_type);
	} else {
		attach_uplink(i, how);
		if (i->attached && on_change)
			on_change();
	}
}

static void on_link(struct nlmsghdr *h)
{
	struct ifinfomsg *m = NLMSG_DATA(h);
	const char *name = link_name(h);
	struct iface *i;

	/* an address of a bridge's port comes as a link too */
	if (m->ifi_family != AF_UNSPEC || m->ifi_type == ARPHRD_LOOPBACK) {
		if (m->ifi_index == LOOPBACK_IFINDEX &&
		    !(h->nlmsg_flags & NLM_F_MULTI))
			routing_lost();
		return;
	}
	i = place(m->ifi_index);
	if (h->nlmsg_type == RTM_DELLINK) {
		if (i && i->index) {
			drop(i);
			*i = (struct iface){};
		}
		return;
	}
	if (!name)
		return;
	if (!i) {
		pr_ratelimited(LOG_WARNING,
			       "more than %d interfaces, ignoring %s",
			       IFACES_MAX, name);
		return;
	}
	if (i->index && strcmp(i->name, name)) {
		iface_log(LOG_INFO, name, "renamed from %s", i->name);
		if (i->attached && !is_uplink(name))
			drop(i);
		i->told = TOLD_NOTHING;
	}
	i->index = m->ifi_index;
	i->seen = true;
	strscpy(i->name, name, sizeof(i->name));
	if (!i->attached)
		use(i, m);
}

static void on_netlink(struct nlmsghdr *h)
{
	struct ip ip;

	routing_noted(h);
	switch (h->nlmsg_type) {
	case RTM_NEWLINK:
	case RTM_DELLINK:
		on_link(h);
		break;
	case RTM_NEWADDR:
		take_link_local();
		if (addrs_note(h, &ip) && !(h->nlmsg_flags & NLM_F_MULTI) &&
		    on_change)
			on_change();
		break;
	case RTM_DELADDR:
		addrs_read(on_netlink);
		break;
	case RTM_NEWRULE:
		/* so netd makes a network the default, which may have been
		 * there for long: RouteController::modifyDefaultNetwork()
		 */
		nets_read();
		if (on_change)
			on_change();
		break;
	case RTM_DELRULE:
		nets_read();
		break;
	default:
		break;
	}
}

static void read_links(void)
{
	struct iface *i;

	for (i = ifaces; i < ifaces + IFACES_MAX; i++)
		i->seen = false;
	nl_dump(RTM_GETLINK, on_netlink);
	for (i = ifaces; i < ifaces + IFACES_MAX; i++)
		if (i->index && !i->seen) {
			drop(i);
			*i = (struct iface){};
		}
}

static void retry(struct timer *t)
{
	(void)t;
	read_links();
}

static void on_lost(void)
{
	net_read();
	routing_lost();
}

void net_read(void)
{
	addrs_read(on_netlink);
	/* before a program is on an interface: it goes by this */
	nets_read();
	read_links();
}

void net_watch(void (*changed)(void))
{
	static const int groups[] = { RTNLGRP_LINK,	   RTNLGRP_IPV4_IFADDR,
				      RTNLGRP_IPV6_IFADDR, RTNLGRP_IPV4_ROUTE,
				      RTNLGRP_IPV6_ROUTE,  RTNLGRP_IPV4_RULE,
				      RTNLGRP_IPV6_RULE,   0 };

	on_change = changed;
	timers_add(&retries);
	nl_watch(groups, on_netlink, on_lost);
	routing_start();
}
