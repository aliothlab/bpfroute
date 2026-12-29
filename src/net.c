// SPDX-License-Identifier: GPL-2.0-or-later
/* The interfaces, the addresses, the routing rule and its routes, as rtnetlink
 * tells of them: programs are attached to what appears, and what is removed by
 * others is restored. The rules and routes of an outbound are in exits.c.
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
#include <linux/fib_rules.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "address.h"
#include "conf.h"
#include "exits.h"
#include "link.h"
#include "map.h"
#include "net.h"
#include "nl.h"
#include "publish.h"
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

static struct routing routing;
static struct told told[MAX_IFACES];
static struct iface ifaces[MAX_IFACES];
static __u32 gen = 1;
static void retry(struct timer *t);
static void restore(struct timer *t);
static struct timers retries = { .ms = NET_RETRY * 1000, .fire = retry };
/* once, when all has been read that there is to read */
static struct timers settled = { .ms = 0, .fire = restore };
static struct timer again, lost;
static bool routing_failed;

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
			routing_failed ? LOG_DEBUG : LOG_WARNING,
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
	routing_failed = !ok;
}

void net_set_routing(const struct routing *now)
{
	routing = *now;
}

/* The routes stay if what is to be has them in the same table. */
void net_remove_routing(const struct routing *a)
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

static void nl_dump(int type);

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

/* How a packet leaves an interface of this type: behind an Ethernet header,
 * as it is, or in some other way that is not known here.
 */
static __u8 framing(unsigned short type)
{
	switch (type) {
	case ARPHRD_ETHER:
		return UPLINK_ETHER;
	case ARPHRD_NONE:
	case ARPHRD_PPP:
	case ARPHRD_RAWIP:
	case ARPHRD_TUNNEL:
	case ARPHRD_TUNNEL6:
	case ARPHRD_SIT:
		return UPLINK_IP;
	default:
		return 0;
	}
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
	__u32 how = framing(m->ifi_type);
	int err;

	ifc->index = m->ifi_index;
	ifc->seen = true;
	snprintf(ifc->name, sizeof(ifc->name), "%s", name);
	ifc->bits = conf_ifname_bits(conf, name);
	ifc->lan = how == UPLINK_ETHER && conf_in_lan(conf, name);
	nl_dump(RTM_GETADDR);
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
		timer_set(&settled, &lost);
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
	if (!usable(m, name, framing(m->ifi_type)))
		return;
	if (!ifc)
		ifc = place_iface(m, name);
	if (ifc)
		use_iface(ifc, m, name);
}

/* This host's addresses, as they are in the kernel's table as well. */
static struct own_addr {
	struct ip ip;
	__u32 gen;
} own_addrs[ADDRS_MAX];
static unsigned int nown;

static void add_addr(const struct ip *ip)
{
	__u8 one = 1;
	unsigned int i;

	for (i = 0; i < nown && memcmp(&own_addrs[i].ip, ip, sizeof(*ip)); i++)
		;
	if (i == nown) {
		if (nown == ADDRS_MAX) {
			pr_ratelimited(
				LOG_WARNING,
				"more than %d local addresses, ignoring the rest",
				ADDRS_MAX);
			return;
		}
		if (!map_set(skel->maps.local_addrs, ip, &one))
			return;
		own_addrs[nown++].ip = *ip;
	}
	own_addrs[i].gen = gen;
}

static void sweep_addrs(void)
{
	unsigned int i = 0;

	while (i < nown) {
		if (own_addrs[i].gen == gen) {
			i++;
			continue;
		}
		unpublish(bpf_map__fd(skel->maps.local_addrs),
			  &own_addrs[i].ip);
		own_addrs[i] = own_addrs[--nown];
	}
}

static void resync_addrs(void)
{
	gen++;
	nl_dump(RTM_GETADDR);
	sweep_addrs();
}

static void resync_links(void)
{
	int i;

	for (i = 0; i < MAX_IFACES; i++)
		ifaces[i].seen = false;
	nl_dump(RTM_GETLINK);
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
	resync_addrs();
	if (ifc)
		map_publish(skel->maps.dev_addrs, &ifc->index, &ifc->addrs);
}

/* The address that a message has, local; false if it has none. */
static bool read_addr(struct nlmsghdr *h, struct ip *ip)
{
	void *address = NULL, *local = NULL, *broadcast = NULL;
	struct ifaddrmsg *m = NLMSG_DATA(h);
	int len = IFA_PAYLOAD(h);
	struct rtattr *a;

	for (a = IFA_RTA(m); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type == IFA_ADDRESS)
			address = RTA_DATA(a);
		else if (a->rta_type == IFA_LOCAL)
			local = RTA_DATA(a);
		else if (a->rta_type == IFA_BROADCAST)
			broadcast = RTA_DATA(a);
	}
	local = local ?: address;
	if (!local)
		return false;
	if (m->ifa_family == AF_INET) {
		ip->a[2] = MAPPED;
		if (broadcast) {
			memcpy(&ip->a[3], broadcast, 4);
			add_addr(ip);
		}
		memcpy(&ip->a[3], local, 4);
		return true;
	}
	if (m->ifa_family == AF_INET6) {
		memcpy(ip, local, sizeof(*ip));
		return true;
	}
	return false;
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
	struct ip ip = {}, *own;

	if (h->nlmsg_type == RTM_DELADDR) {
		on_addr_gone(ifc);
		return;
	}
	/* not this host's as long as another one may have it */
	if ((m->ifa_flags & (IFA_F_TENTATIVE | IFA_F_OPTIMISTIC)) ==
	    IFA_F_TENTATIVE)
		return;
	if (!read_addr(h, &ip))
		return;
	add_addr(&ip);
	if (!ifc)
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
	switch (h->nlmsg_type) {
	case RTM_NEWLINK:
	case RTM_DELLINK:
		on_link(h);
		break;
	case RTM_NEWADDR:
	case RTM_DELADDR:
		on_addr(h);
		break;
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

/* As much as the kernel puts into one message at most, netlink_dump(). Not static:
 * what is read here may have to be asked about, which reads as well.
 */
#define NL_BUFFER 32768

/* false when the kernel has nothing more to say about a dump */
static bool nl_read(int fd, int flags, bool *interrupted)
{
	struct sockaddr_nl from;
	socklen_t len = sizeof(from);
	char buf[NL_BUFFER];
	struct nlmsghdr *h;
	ssize_t n;

	n = recvfrom(fd, buf, sizeof(buf), flags, (struct sockaddr *)&from,
		     &len);
	if (n < 0 && errno == ENOBUFS) {
		pr_ratelimited(
			LOG_NOTICE,
			"netlink receive buffer overrun, reading everything again");
		resync_addrs();
		resync_links();
		timer_set(&settled, &lost);
		exits_lost();
		return true;
	}
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return true;
	if (n <= 0)
		die("netlink: %s", strerror(errno));
	if (from.nl_pid)
		return true;
	for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
		if (h->nlmsg_flags & NLM_F_DUMP_INTR)
			*interrupted = true;
		if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR)
			return false;
		on_netlink(h);
	}
	return true;
}

/* A list that changed while the kernel sent it is asked for again. */
static void nl_dump(int type)
{
	struct {
		struct nlmsghdr h;
		struct rtgenmsg g;
	} req = {
		.h = { .nlmsg_len = sizeof(req),
		       .nlmsg_type = type,
		       .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP },
		.g = { .rtgen_family = AF_UNSPEC },
	};
	bool interrupted;
	int fd, tries = 0;

	do {
		fd = nl_open(NETLINK_ROUTE, 0);
		interrupted = false;
		if (send(fd, &req, sizeof(req), 0) < 0)
			die("netlink: %s", strerror(errno));
		while (nl_read(fd, 0, &interrupted))
			;
		close(fd);
	} while (interrupted && ++tries < 5);
}

static void on_changes(struct watch *w, uint32_t events)
{
	bool interrupted;

	(void)events;
	nl_read(w->fd, MSG_DONTWAIT, &interrupted);
}

static int nl_watch(void)
{
	bool routes = routing.table || exits_any();
	int fd = nl_open(NETLINK_ROUTE,
			 RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR |
				 (routes ? RTMGRP_IPV4_ROUTE |
						   RTMGRP_IPV6_ROUTE |
						   RTMGRP_IPV4_RULE :
					   0));
	int group = RTNLGRP_IPV6_RULE;

	if (routes && setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
				 &group, sizeof(group)))
		die("netlink: %s", strerror(errno));
	return fd;
}

static struct watch changes = { .fd = -1, .ready = on_changes };

void net_watch(void)
{
	timers_add(&retries);
	timers_add(&settled);
	changes.fd = nl_watch();
	if (!watch_set(&changes, EPOLLIN))
		die("netlink: %s", strerror(errno));
	ensure_routing();
	exits_start();
}

void net_addrs(void)
{
	nl_dump(RTM_GETADDR);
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

	nl_dump(RTM_GETLINK);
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

static void restore(struct timer *t)
{
	(void)t;
	ensure_routing();
}

static void retry(struct timer *t)
{
	(void)t;
	resync_links();
	ensure_routing();
}
