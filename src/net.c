// SPDX-License-Identifier: GPL-2.0-or-later
/* The interfaces, the addresses, the routing rule and its routes, as rtnetlink
 * tells of them: programs are attached to what appears, and what is removed by
 * others is restored. The rules and routes of an outbound are in exits.c.
 */
#define pr_fmt(fmt) "net: " fmt
#include <errno.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <linux/fib_rules.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "exits.h"
#include "load.h"
#include "net.h"

#define MAX_IFACES 256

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

struct routing routing;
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

int nl_open(int protocol, __u32 groups)
{
	struct sockaddr_nl a = { .nl_family = AF_NETLINK, .nl_groups = groups };
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);

	if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof(a)))
		die("netlink: %s", strerror(errno));
	return fd;
}

void nl_put(struct nlmsghdr *h, int type, const void *data, size_t len)
{
	struct rtattr *a = (void *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));

	a->rta_type = type;
	a->rta_len = RTA_LENGTH(len);
	memcpy(RTA_DATA(a), data, len);
	h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + RTA_ALIGN(a->rta_len);
}

int nl_request(int protocol, struct nlmsghdr *h)
{
	struct nlmsghdr *reply;
	char buf[4096];
	int fd = nl_open(protocol, 0), err = EIO;
	ssize_t n;

	h->nlmsg_flags |= NLM_F_REQUEST | NLM_F_ACK;
	if (send(fd, h, h->nlmsg_len, 0) == (ssize_t)h->nlmsg_len) {
		n = recv(fd, buf, sizeof(buf), 0);
		reply = (struct nlmsghdr *)buf;
		if (n >= (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr)) &&
		    reply->nlmsg_type == NLMSG_ERROR)
			err = -((struct nlmsgerr *)NLMSG_DATA(reply))->error;
	}
	close(fd);
	return err;
}

/* The kernel asks a neighbour whether it is there, by ARP or neighbour discovery,
 * unless it heard from it just now. That one has gone, or that there is no room
 * for it, is nothing to tell.
 */
void net_ask(const struct neighbour *who)
{
	struct {
		struct nlmsghdr h;
		struct ndmsg n;
		char attrs[32];
	} req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.n)),
		       .nlmsg_type = RTM_NEWNEIGH,
		       .nlmsg_flags = NLM_F_CREATE },
		.n = { .ndm_family = is_v4(&who->ip) ? AF_INET : AF_INET6,
		       .ndm_ifindex = (int)who->ifindex,
		       .ndm_flags = NTF_USE },
	};

	if (is_v4(&who->ip))
		nl_put(&req.h, NDA_DST, &who->ip.a[3], 4);
	else
		nl_put(&req.h, NDA_DST, &who->ip, sizeof(who->ip));
	nl_request(NETLINK_ROUTE, &req.h);
}

/* The rule and the routes that hand a marked packet to this host, where
 * sk_lookup gives it to a proxy. Their protocol is kernel: systemd-networkd
 * removes the rules and routes of others, but not those.
 */
static int rule(int type, int family, const struct routing *a)
{
	struct {
		struct nlmsghdr h;
		struct fib_rule_hdr r;
		char attrs[64];
	} req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.r)),
		       .nlmsg_type = type,
		       .nlmsg_flags = type == RTM_NEWRULE ?
					      NLM_F_CREATE | NLM_F_EXCL :
					      0 },
		.r = { .family = family, .action = FR_ACT_TO_TBL },
	};
	__u8 protocol = RTPROT_KERNEL;

	nl_put(&req.h, FRA_PRIORITY, &a->priority, sizeof(__u32));
	nl_put(&req.h, FRA_FWMARK, &a->mark, sizeof(__u32));
	nl_put(&req.h, FRA_TABLE, &a->table, sizeof(__u32));
	nl_put(&req.h, FRA_PROTOCOL, &protocol, sizeof(protocol));
	return nl_request(NETLINK_ROUTE, &req.h);
}

static int local_route(int type, int family, const struct routing *a)
{
	struct {
		struct nlmsghdr h;
		struct rtmsg r;
		char attrs[64];
	} req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.r)),
		       .nlmsg_type = type,
		       .nlmsg_flags = type == RTM_NEWROUTE ?
					      NLM_F_CREATE | NLM_F_EXCL :
					      0 },
		.r = { .rtm_family = family,
		       .rtm_protocol = RTPROT_KERNEL,
		       .rtm_scope = RT_SCOPE_HOST,
		       .rtm_type = RTN_LOCAL },
	};

	nl_put(&req.h, RTA_TABLE, &a->table, sizeof(__u32));
	nl_put(&req.h, RTA_OIF, &(__u32){ LOOPBACK_IFINDEX }, sizeof(__u32));
	return nl_request(NETLINK_ROUTE, &req.h);
}

bool nl_absent(int err, int family)
{
	return err == ENOENT || err == ESRCH || err == EEXIST ||
	       (family == AF_INET6 &&
		(err == EAFNOSUPPORT || err == EOPNOTSUPP));
}

/* Asks for one thing and says what became of it, in the words of ip(8). */
static bool request(int type, int family, const struct routing *a)
{
	bool is_rule = type == RTM_NEWRULE || type == RTM_DELRULE;
	bool add = type == RTM_NEWRULE || type == RTM_NEWROUTE;
	const char *ip = family == AF_INET ? "IPv4" : "IPv6";
	int err = is_rule ? rule(type, family, a) :
			    local_route(type, family, a);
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
		ok &= request(RTM_NEWRULE, families[i], &routing) &&
		      request(RTM_NEWROUTE, families[i], &routing);
	if (!ok)
		timer_set(&retries, &again);
	routing_failed = !ok;
}

/* The routes stay if what is to be has them in the same table. */
void net_remove_routing(const struct routing *a)
{
	static const int families[] = { AF_INET, AF_INET6 };
	unsigned int i;

	if (!a->table)
		return;
	for (i = 0; i < 2; i++) {
		request(RTM_DELRULE, families[i], a);
		if (a->table != routing.table)
			request(RTM_DELROUTE, families[i], a);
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
	prog_detach("lan_ingress_%u", index);
	prog_detach("lan_egress_%u", index);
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
	prog_detach("uplink_egress_%u", ifc->index);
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
	}
	return 0;
}

static void on_link(struct nlmsghdr *h)
{
	struct ifinfomsg *m = NLMSG_DATA(h);
	struct iface *ifc = find_iface(m->ifi_index);
	int len = IFLA_PAYLOAD(h);
	const char *name = NULL;
	__u32 how = framing(m->ifi_type);
	struct rtattr *a;
	bool renamed, ok;
	int err;

	if (m->ifi_family != AF_UNSPEC)
		return;
	if (m->ifi_index == LOOPBACK_IFINDEX && !(h->nlmsg_flags & NLM_F_MULTI))
		timer_set(&settled, &lost);
	for (a = IFLA_RTA(m); RTA_OK(a, len); a = RTA_NEXT(a, len))
		if (a->rta_type == IFLA_IFNAME)
			name = RTA_DATA(a);
	if (ifc && (h->nlmsg_type == RTM_DELLINK || !name)) {
		iface_log(LOG_INFO, ifc->name, "removed");
		drop_iface(ifc);
		ifc = NULL;
	}
	/* It stays as it is until it is changed below: without its entries the
	 * packets of a LAN host would pass undecided.
	 */
	renamed = ifc && strcmp(name, ifc->name);
	if (renamed)
		iface_log(LOG_INFO, name, "renamed from %s", ifc->name);
	if (ifc)
		ifc->seen = true;
	if (h->nlmsg_type == RTM_DELLINK && !ifc) {
		prog_detach("uplink_egress_%u", m->ifi_index);
		drop_lan_links(m->ifi_index);
		clear_warned(m->ifi_index);
	}
	if (h->nlmsg_type == RTM_DELLINK || !name || (ifc && !renamed))
		return;
	if (how != UPLINK_ETHER && conf_in_lan(&conf, name) &&
	    warn_once(m->ifi_index, WARNED_UNFIT))
		iface_log(
			LOG_WARNING, name,
			"in lan but not an Ethernet device, not routing its traffic");
	if (!how) {
		if (m->ifi_type != ARPHRD_LOOPBACK &&
		    warn_once(m->ifi_index, WARNED_UNKNOWN))
			iface_log(LOG_INFO, name,
				  "unsupported link type %u, ignoring",
				  m->ifi_type);
		return;
	}
	if (!renamed)
		ifc = find_iface(0);
	if (!ifc) {
		if (warn_once(m->ifi_index, WARNED_FULL))
			iface_log(LOG_WARNING, name,
				  "more than %d interfaces, ignoring",
				  MAX_IFACES);
		return;
	}
	ifc->index = m->ifi_index;
	ifc->seen = true;
	snprintf(ifc->name, sizeof(ifc->name), "%s", name);
	ifc->bits = conf_ifname_bits(&conf, name);
	ifc->lan = how == UPLINK_ETHER && conf_in_lan(&conf, name);
	nl_dump(RTM_GETADDR);
	ok = map_publish(skel->maps.dev_addrs, &ifc->index, &ifc->addrs);
	if (ifc->lan)
		ok = ok &&
		     map_set(skel->maps.by_iif, &ifc->index, &ifc->bits) &&
		     prog_attach(skel->progs.lan_ingress, AT_TCX, ifc->index,
				 "lan_ingress_%u", ifc->index) &&
		     prog_attach(skel->progs.lan_egress, AT_TCX, ifc->index,
				 "lan_egress_%u", ifc->index);
	else
		leave_lan(ifc->index);
	ok = ok &&
	     prog_attach(skel->progs.uplink_egress, AT_TCX, ifc->index,
			 "uplink_egress_%u", ifc->index) &&
	     map_set(skel->maps.uplinks, &ifc->index, &how);
	err = errno;
	if (ok) {
		iface_log(LOG_INFO, name, "attached as %s",
			  ifc->lan	   ? "LAN interface" :
			  how == UPLINK_IP ? "layer 3 uplink" :
					     "uplink");
		clear_warned(m->ifi_index);
		return;
	}
	forget_iface(ifc);
	timer_set(&retries, &again);
	iface_log(warn_once(m->ifi_index, WARNED_FAILED) ? LOG_WARNING :
							   LOG_DEBUG,
		  name, "failed to attach: %s, retrying every %d s",
		  strerror(err), NET_RETRY);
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

static void on_addr(struct nlmsghdr *h)
{
	struct ifaddrmsg *m = NLMSG_DATA(h);
	struct iface *ifc = find_iface(m->ifa_index);
	void *address = NULL, *local = NULL, *broadcast = NULL;
	int len = IFA_PAYLOAD(h);
	struct ip ip = {}, *own;
	struct rtattr *a;

	if (h->nlmsg_type == RTM_DELADDR) {
		if (ifc)
			memset(&ifc->addrs, 0, sizeof(ifc->addrs));
		resync_addrs();
		if (ifc)
			map_publish(skel->maps.dev_addrs, &ifc->index,
				    &ifc->addrs);
		return;
	}
	/* not this host's as long as another one may have it */
	if ((m->ifa_flags & (IFA_F_TENTATIVE | IFA_F_OPTIMISTIC)) ==
	    IFA_F_TENTATIVE)
		return;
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
		return;
	if (m->ifa_family == AF_INET) {
		ip.a[2] = MAPPED;
		if (broadcast) {
			memcpy(&ip.a[3], broadcast, 4);
			add_addr(&ip);
		}
		memcpy(&ip.a[3], local, 4);
	} else if (m->ifa_family == AF_INET6) {
		memcpy(&ip, local, sizeof(ip));
	} else {
		return;
	}
	add_addr(&ip);

	if (!ifc)
		return;
	if (is_v4(&ip)) {
		if ((ntohl(ip.a[3]) >> 16) == 0xa9fe)
			return;
		own = &ifc->addrs.v4;
	} else {
		own = (ntohl(ip.a[0]) >> 22) == 0x3fa ? &ifc->addrs.link :
							&ifc->addrs.v6;
	}
	if (!is_zero(own))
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
	}
}

/* false when the kernel has nothing more to say about a dump */
static bool nl_read(int fd, int flags, bool *interrupted)
{
	struct sockaddr_nl from;
	socklen_t len = sizeof(from);
	char buf[65536];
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
	for (i = 0; i < conf.nlans; i++)
		await_link(links, conf.lans[i]);
	for (i = 0; i < OUT_MAX; i++)
		if (conf.outs[i].oifname[0])
			await_link(links, conf.outs[i].oifname);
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
