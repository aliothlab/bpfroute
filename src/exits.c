// SPDX-License-Identifier: GPL-2.0-or-later
/* Outbounds bound to an interface. Each has a mark and a routing table selected
 * by it. The table contains the routes through the interface, if it is
 * available, and an unreachable route with a lower priority, so that the lookup
 * never continues with the main table. Packets that already have the address of
 * the interface use the same table, or the main table if they are sent to a
 * LAN.
 *
 * Notifications are not processed individually. Any relevant change causes the
 * complete state to be read again and compared with the desired one, so lost or
 * reordered notifications do no harm.
 */
#define pr_fmt(...) "net: " __VA_ARGS__
#include <errno.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <linux/fib_rules.h>
#include <linux/inet_diag.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "address.h"
#include "conf.h"
#include "exits.h"
#include "map.h"
#include "nl.h"
#include "publish.h"
#include "lib/log.h"
#include "lib/loop.h"

#define LANS_MAX 256
#define PREFIXES_MAX 64
#define RULES_MAX 512
#define ROUTES_MAX 256
#define METRICS_MAX 128
#define LAST_METRIC 0xffffffffu
/* default metric of IPv6 routes */
#define V6_METRIC 1024
/* The default route may arrive shortly after the address. No warning is logged
 * during this time.
 */
#define ROUTER_DELAY 2

static const int families[] = { AF_INET, AF_INET6 };

struct prefix {
	struct ip ip;
	__u32 len;
	__u32 family;
};

/* A policy routing rule: source, destination and mark. Zero matches anything.
 */
struct selector {
	__u32 family;
	__u32 priority;
	__u32 mark;
	__u32 table;
	struct prefix from;
	struct prefix to;
};

/* a route in the table of an outbound */
struct way {
	__u32 family;
	__u32 type;
	__u32 scope;
	__u32 metric;
	__u32 onlink;
	__u32 index;
	__u32 via; /* address family of the gateway, or 0 */
	struct prefix to;
	struct ip router;
	struct ip from;
	__u32 nmetrics;
	__u8 metrics[METRICS_MAX];
};

struct ways {
	struct way list[ROUTES_MAX];
	size_t n;
};

struct selectors {
	struct selector list[RULES_MAX];
	size_t n;
};

enum { NEVER_SEEN, IN_USE, MISSED };

/* State of the interface of an outbound. linked and held: the interface index
 * and addresses currently stored in the maps. told and said: what was last
 * logged. no_router: since when an Ethernet interface has had no default route,
 * by family.
 */
struct link {
	__u32 index;
	bool up;
	bool ether;
	struct ip addrs[ADDRS_OF_EXIT];
	__u32 naddrs;
	__u32 linked;
	struct ip held[ADDRS_OF_EXIT];
	__u32 nheld;
	struct exit published;
	struct exit said;
	int told;
	bool told_filter;
	struct timer no_router[2];
	bool told_router[2];
};

static struct exit_routing exits[OUT_MAX], before[OUT_MAX];
static struct link links[OUT_MAX];
static __u32 lan_links[LANS_MAX];
static size_t nlan_links;
/* all local addresses, with the index of their interface */
static struct owned {
	struct ip ip;
	__u32 index;
} addrs[ADDRS_MAX];
static size_t naddrs;
static struct prefix lans[PREFIXES_MAX];
static size_t nlans;
static void exits_changed(struct timer *t);
static void no_router(struct timer *t);
/* runs once after all pending notifications have been read */
static struct timers changed = { .ms = 0, .fire = exits_changed };
static struct timers retries = { .ms = NET_RETRY * 1000,
				 .fire = exits_changed };
/* delay before a missing default route is reported */
static struct timers routers = { .ms = ROUTER_DELAY * 1000, .fire = no_router };
static struct timer change, retrying;
/* a failure has been logged and is not repeated on every retry */
static bool failed;
/* whether the previous programs are gone, before that nothing they may need is
 * removed
 */
static bool replaced;

static int family_of(const struct ip *ip)
{
	return is_v4(ip) ? AF_INET : AF_INET6;
}

static __u32 bits_of(int family)
{
	return family == AF_INET ? 32 : 128;
}

static const char *name_of(int family)
{
	return family == AF_INET ? "IPv4" : "IPv6";
}

static void read_ip(struct ip *ip, int family, const void *data)
{
	*ip = (struct ip){};
	if (family == AF_INET) {
		ip->a[2] = MAPPED;
		memcpy(&ip->a[3], data, 4);
	} else {
		memcpy(ip, data, sizeof(*ip));
	}
}

static void put_ip(struct nl_req *req, int type, int family,
		   const struct ip *ip)
{
	if (family == AF_INET)
		nl_put(req, type, &ip->a[3], 4);
	else
		nl_put(req, type, ip, sizeof(*ip));
}

static bool in_lans(__u32 index)
{
	size_t i;

	for (i = 0; i < nlan_links && lan_links[i] != index; i++)
		;
	return i < nlan_links;
}

static __u32 number(const struct rtattr *a)
{
	__u32 n = 0;

	memcpy(&n, RTA_DATA(a), RTA_PAYLOAD(a) < 4 ? RTA_PAYLOAD(a) : 4);
	return n;
}

/* Request a dump. If it changes while being read, the request is repeated, so
 * begin() must reset the result. Returns false on error.
 */
struct list {
	void (*begin)(void *ctx);
	void (*each)(void *ctx, struct nlmsghdr *h);
	void *ctx;
};

static bool ask_once(int protocol, struct nlmsghdr *req,
		     const struct list *list, bool *interrupted)
{
	static char buf[65536];
	int fd = nl_open(protocol, 0), one = 1;
	bool done = false;
	struct nlmsghdr *h;
	int err = 0;
	ssize_t n;

	setsockopt(fd, SOL_NETLINK, NETLINK_GET_STRICT_CHK, &one, sizeof(one));
	*interrupted = false;
	if (send(fd, req, req->nlmsg_len, 0) < 0)
		err = errno;
	while (!done && !err) {
		n = recv(fd, buf, sizeof(buf), 0);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			err = n ? errno : EIO;
			break;
		}
		for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, n);
		     h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_flags & NLM_F_DUMP_INTR)
				*interrupted = true;
			done = h->nlmsg_type == NLMSG_DONE ||
			       h->nlmsg_type == NLMSG_ERROR;
			/* NLMSG_ERROR and NLMSG_DONE both start with the error
			 * code
			 */
			if (done && NLMSG_PAYLOAD(h, 0) >= sizeof(int))
				err = -*(int *)NLMSG_DATA(h);
			if (done)
				break;
			list->each(list->ctx, h);
		}
	}
	close(fd);
	errno = err;
	return !err;
}

static bool ask(int protocol, struct nlmsghdr *req, const struct list *list)
{
	bool interrupted, ok;
	int tries = 0;

	req->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	do {
		if (list->begin)
			list->begin(list->ctx);
		ok = ask_once(protocol, req, list, &interrupted);
	} while (interrupted && ++tries < 5);
	if (ok && interrupted)
		errno = EAGAIN;
	return ok && !interrupted;
}

/* Interfaces, by name, and whether they are up. */

static void begin_links(void *ctx)
{
	struct link *l = ctx;

	for (; l < (struct link *)ctx + OUT_MAX; l++) {
		l->index = 0;
		l->up = false;
	}
	nlan_links = 0;
}

static void on_link(void *ctx, struct nlmsghdr *h)
{
	struct ifinfomsg *m = NLMSG_DATA(h);
	const unsigned int carries = IFF_UP | IFF_RUNNING;
	int len = IFLA_PAYLOAD(h);
	struct link *l = ctx;
	struct rtattr *a;
	int i;

	for (a = IFLA_RTA(m); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type != IFLA_IFNAME)
			continue;
		if (m->ifi_type == ARPHRD_ETHER && nlan_links < LANS_MAX &&
		    conf_in_lan(conf, RTA_DATA(a)))
			lan_links[nlan_links++] = m->ifi_index;
		for (i = 0; i < OUT_MAX; i++) {
			if (!exits[i].mark ||
			    strcmp(exits[i].oifname, RTA_DATA(a)))
				continue;
			l[i].index = m->ifi_index;
			l[i].up = (m->ifi_flags & carries) == carries;
			l[i].ether = m->ifi_type == ARPHRD_ETHER;
		}
	}
}

/* Addresses of the interfaces, and prefixes of the LANs. */

static void begin_addrs(void *ctx)
{
	struct link *l = ctx;

	for (; l < (struct link *)ctx + OUT_MAX; l++)
		l->naddrs = 0;
	naddrs = 0;
	nlans = 0;
}

static bool link_local(const struct ip *ip)
{
	return is_v4(ip) ? ntohl(ip->a[3]) >> 16 == 0xa9fe :
			   ntohl(ip->a[0]) >> 22 == 0x3fa;
}

static struct prefix prefix_of(const struct ip *ip, __u32 len)
{
	struct prefix p = { *ip, len, family_of(ip) };
	__u32 i, first = p.family == AF_INET ? 96 : 0;

	for (i = first + len; i < 128; i++)
		p.ip.a[i / 32] &= ~htonl(1u << (31 - i % 32));
	return p;
}

static void add_lan(const struct prefix *p)
{
	size_t i;

	for (i = 0; i < nlans; i++)
		if (!memcmp(&lans[i], p, sizeof(*p)))
			return;
	if (nlans < PREFIXES_MAX)
		lans[nlans++] = *p;
	else
		pr_ratelimited(
			LOG_WARNING,
			"more than %d networks in lan, ignoring the rest",
			PREFIXES_MAX);
}

static void on_addr(void *ctx, struct nlmsghdr *h)
{
	struct ifaddrmsg *m = NLMSG_DATA(h);
	void *address = NULL, *local = NULL;
	int len = IFA_PAYLOAD(h), i;
	struct link *l = ctx;
	struct prefix p;
	struct rtattr *a;
	struct ip ip;

	if ((m->ifa_family != AF_INET && m->ifa_family != AF_INET6) ||
	    (m->ifa_flags & (IFA_F_TENTATIVE | IFA_F_OPTIMISTIC)) ==
		    IFA_F_TENTATIVE)
		return;
	for (a = IFA_RTA(m); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type == IFA_ADDRESS)
			address = RTA_DATA(a);
		else if (a->rta_type == IFA_LOCAL)
			local = RTA_DATA(a);
	}
	if (!address)
		return;
	read_ip(&ip, m->ifa_family, address);
	if (link_local(&ip))
		return;
	if (in_lans(m->ifa_index)) {
		p = prefix_of(&ip, m->ifa_prefixlen);
		add_lan(&p);
	}
	if (local)
		read_ip(&ip, m->ifa_family, local);
	if (naddrs < ADDRS_MAX)
		addrs[naddrs++] = (struct owned){ ip, m->ifa_index };
	for (i = 0; i < OUT_MAX; i++)
		if (l[i].index == m->ifa_index && l[i].naddrs < ADDRS_OF_EXIT)
			l[i].addrs[l[i].naddrs++] = ip;
}

/* Keep the current address as long as it exists. */
static struct ip address_of(const struct link *l, int family,
			    const struct ip *used)
{
	const struct ip *first = NULL;
	__u32 i;

	for (i = 0; i < l->naddrs; i++) {
		if (family_of(&l->addrs[i]) != family)
			continue;
		if (!memcmp(&l->addrs[i], used, sizeof(*used)))
			return *used;
		first = first ?: &l->addrs[i];
	}
	return first ? *first : (struct ip){};
}

/* Policy routing rules. As in net.c, they use protocol kernel. */

static int change_rule(int type, const struct selector *s, bool again)
{
	struct nl_req req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.rule)),
		       .nlmsg_type = type },
		.rule = { .family = s->family,
			  .action = FR_ACT_TO_TBL,
			  .src_len = s->from.len,
			  .dst_len = s->to.len },
	};
	__u8 protocol = RTPROT_KERNEL;

	if (type == RTM_NEWRULE)
		req.h.nlmsg_flags = NLM_F_CREATE | (again ? 0 : NLM_F_EXCL);
	nl_put(&req, FRA_PRIORITY, &s->priority, sizeof(__u32));
	nl_put(&req, FRA_TABLE, &s->table, sizeof(__u32));
	nl_put(&req, FRA_PROTOCOL, &protocol, sizeof(protocol));
	if (s->mark)
		nl_put(&req, FRA_FWMARK, &s->mark, sizeof(__u32));
	if (s->from.len)
		put_ip(&req, FRA_SRC, s->family, &s->from.ip);
	if (s->to.len)
		put_ip(&req, FRA_DST, s->family, &s->to.ip);
	return nl_request(NETLINK_ROUTE, &req.h);
}

static void begin_rules(void *ctx)
{
	((struct selectors *)ctx)->n = 0;
}

static bool add_rule(struct selectors *all, const struct selector *s)
{
	if (all->n == RULES_MAX) {
		pr_ratelimited(LOG_WARNING,
			       "more than %d routing rules, ignoring the rest",
			       RULES_MAX);
		return false;
	}
	all->list[all->n++] = *s;
	return true;
}

static void on_rule(void *ctx, struct nlmsghdr *h)
{
	struct fib_rule_hdr *r = NLMSG_DATA(h);
	int len = h->nlmsg_len - NLMSG_LENGTH(sizeof(*r));
	struct rtattr *a = (void *)((char *)r + NLMSG_ALIGN(sizeof(*r)));
	struct selector s = { .family = r->family, .table = r->table };
	__u32 protocol = 0;

	for (; RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		switch (a->rta_type) {
		case FRA_PRIORITY:
			s.priority = number(a);
			break;
		case FRA_FWMARK:
			s.mark = number(a);
			break;
		case FRA_TABLE:
			s.table = number(a);
			break;
		case FRA_PROTOCOL:
			protocol = number(a);
			break;
		case FRA_SRC:
			read_ip(&s.from.ip, r->family, RTA_DATA(a));
			s.from.len = r->src_len;
			s.from.family = r->family;
			break;
		case FRA_DST:
			read_ip(&s.to.ip, r->family, RTA_DATA(a));
			s.to.len = r->dst_len;
			s.to.family = r->family;
			break;
		default:
			break;
		}
	}
	if (protocol == RTPROT_KERNEL && r->action == FR_ACT_TO_TBL)
		add_rule(ctx, &s);
}

static bool read_rules(struct selectors *there)
{
	struct {
		struct nlmsghdr h;
		struct fib_rule_hdr r;
	} req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.r)),
		       .nlmsg_type = RTM_GETRULE },
	};

	return ask(NETLINK_ROUTE, &req.h,
		   &(struct list){ begin_rules, on_rule, there });
}

static bool find_rule(const struct selectors *all, const struct selector *s)
{
	size_t i;

	for (i = 0; i < all->n; i++)
		if (!memcmp(&all->list[i], s, sizeof(*s)))
			return true;
	return false;
}

static struct selector by_mark(const struct exit_routing *e, int family)
{
	return (struct selector){ .family = family,
				  .priority = e->priority,
				  .mark = e->mark,
				  .table = e->table };
}

static bool is_by_source(const struct selector *s, const struct exit_routing *e)
{
	return s->priority == e->priority + 1 && s->from.len &&
	       (s->table == e->table || s->table == RT_TABLE_MAIN);
}

/* The rules for LANs are added first. All of these rules have the same
 * priority, and the kernel uses the one added first.
 */
static void rules_from(struct selectors *want, const struct ip *ip,
		       const struct exit_routing *e)
{
	struct selector s = {
		.family = family_of(ip),
		.priority = e->priority + 1,
		.table = RT_TABLE_MAIN,
		.from.ip = *ip,
	};
	size_t n;

	s.from.family = s.family;
	s.from.len = bits_of(s.family);
	for (n = 0; n < nlans; n++) {
		s.to = lans[n];
		if (s.to.family == s.family && s.to.len && !find_rule(want, &s))
			add_rule(want, &s);
	}
	s.to = (struct prefix){};
	s.table = e->table;
	add_rule(want, &s);
}

static void rules_by_source(struct selectors *want)
{
	const struct link *l;
	__u32 i, k;

	for (i = 0; i < OUT_MAX; i++) {
		l = &links[i];
		for (k = 0; exits[i].mark && l->index && k < l->naddrs; k++)
			rules_from(want, &l->addrs[k], &exits[i]);
	}
}

static bool log_changed(const char *what, int err, int family, bool add,
			int level)
{
	const char *ip = name_of(family);

	if (nl_absent(err, family))
		return true;
	if (err && add) {
		log_line(
			failed ? LOG_DEBUG : LOG_WARNING,
			pr_fmt("%s %s: failed to add: %s, retrying every %d s"),
			ip, what, strerror(err), NET_RETRY);
		return false;
	}
	if (err) {
		log_line(failed ? LOG_DEBUG : LOG_WARNING,
			 pr_fmt("%s %s: failed to remove: %s"), ip, what,
			 strerror(err));
		return false;
	}
	if (level == LOG_NOTICE)
		pr_ratelimited(LOG_NOTICE, "%s %s: was removed, restored", ip,
			       what);
	else
		log_line(level, pr_fmt("%s %s: %s"), ip, what,
			 add ? "added" : "removed");
	return true;
}

static bool do_rule(int type, const struct selector *s, bool again)
{
	bool add = type == RTM_NEWRULE;
	char from[INET6_ADDRSTRLEN], what[160];

	if (s->mark) {
		snprintf(what, sizeof(what),
			 "rule priority %u fwmark %#x lookup %u", s->priority,
			 s->mark, s->table);
		return log_changed(what, change_rule(type, s, again), s->family,
				   add,
				   starting || !add ? LOG_INFO : LOG_NOTICE);
	}
	snprintf(from, sizeof(from), "%s", ip_str(&s->from.ip));
	snprintf(what, sizeof(what),
		 "rule priority %u from %s to %s/%u lookup %u", s->priority,
		 from, s->to.len ? ip_str(&s->to.ip) : "any", s->to.len,
		 s->table);
	return log_changed(what, change_rule(type, s, again), s->family, add,
			   LOG_DEBUG);
}

/* Rules for LANs must precede the others. If a new one is added, add the
 * existing other rules again and delete the first copy of each.
 */
static bool move_behind(const struct selectors *there, int family)
{
	const struct selector *s;
	bool ok = true;
	size_t i;
	int e;

	for (s = there->list, i = 0; i < there->n; i++, s++) {
		for (e = 0; e < OUT_MAX; e++)
			if (exits[e].mark && s->family == (__u32)family &&
			    is_by_source(s, &exits[e]) && !s->to.len)
				break;
		if (e < OUT_MAX)
			ok &= do_rule(RTM_NEWRULE, s, true) &&
			      do_rule(RTM_DELRULE, s, true);
	}
	return ok;
}

static bool update_rules(void)
{
	static struct selectors there, want;
	bool ok = true, lan[2] = {}, owned;
	struct selector s;
	size_t i;
	int e, f;

	if (!read_rules(&there))
		return false;
	want.n = 0;
	for (e = 0; e < OUT_MAX; e++) {
		for (f = 0; exits[e].mark && f < 2; f++) {
			s = by_mark(&exits[e], families[f]);
			add_rule(&want, &s);
		}
	}
	rules_by_source(&want);
	for (i = 0; i < want.n; i++) {
		if (find_rule(&there, &want.list[i]))
			continue;
		ok &= do_rule(RTM_NEWRULE, &want.list[i], false);
		lan[want.list[i].family == AF_INET6] |= want.list[i].to.len;
	}
	for (f = 0; f < 2; f++)
		if (lan[f])
			ok &= move_behind(&there, families[f]);
	for (i = 0; i < there.n; i++) {
		owned = false;
		for (e = 0; e < OUT_MAX; e++)
			owned |= exits[e].mark &&
				 is_by_source(&there.list[i], &exits[e]);
		if (owned && replaced && !find_rule(&want, &there.list[i]))
			ok &= do_rule(RTM_DELRULE, &there.list[i], false);
	}
	return ok;
}

/* Routes. */

static int change_route(int type, __u32 table, const struct way *w)
{
	struct nl_req req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.route)),
		       .nlmsg_type = type },
		.route = { .rtm_family = w->family,
			   .rtm_dst_len = w->to.len,
			   .rtm_protocol = RTPROT_KERNEL,
			   .rtm_scope = w->scope,
			   .rtm_type = w->type,
			   .rtm_flags = w->onlink ? RTNH_F_ONLINK : 0 },
	};
	struct {
		__u16 family;
		__u8 ip[16];
	} via = { .family = AF_INET6 };

	if (type == RTM_NEWROUTE)
		req.h.nlmsg_flags = NLM_F_CREATE | NLM_F_EXCL;
	nl_put(&req, RTA_TABLE, &table, sizeof(table));
	nl_put(&req, RTA_PRIORITY, &w->metric, sizeof(w->metric));
	if (w->to.len)
		put_ip(&req, RTA_DST, w->family, &w->to.ip);
	if (w->type == RTN_UNICAST)
		nl_put(&req, RTA_OIF, &w->index, sizeof(w->index));
	if (w->via == w->family) {
		put_ip(&req, RTA_GATEWAY, w->family, &w->router);
	} else if (w->via) {
		memcpy(via.ip, &w->router, sizeof(via.ip));
		nl_put(&req, RTA_VIA, &via, sizeof(via));
	}
	if (!is_zero(&w->from))
		put_ip(&req, RTA_PREFSRC, w->family, &w->from);
	if (w->nmetrics)
		nl_put(&req, RTA_METRICS, w->metrics, w->nmetrics);
	return nl_request(NETLINK_ROUTE, &req.h);
}

static void begin_ways(void *ctx)
{
	((struct ways *)ctx)->n = 0;
}

static bool add_way(struct ways *all, const struct way *w)
{
	if (all->n == ROUTES_MAX) {
		pr_ratelimited(
			LOG_WARNING,
			"more than %d routes of an outbound, ignoring the rest",
			ROUTES_MAX);
		return false;
	}
	all->list[all->n++] = *w;
	return true;
}

static void read_router(struct way *w, const struct rtattr *a)
{
	const struct rtvia *via = RTA_DATA(a);

	if (a->rta_type == RTA_GATEWAY) {
		w->via = w->family;
		read_ip(&w->router, w->family, RTA_DATA(a));
	} else if (a->rta_type == RTA_VIA) {
		w->via = via->rtvia_family;
		read_ip(&w->router, w->via, via->rtvia_addr);
	}
}

/* Use the nexthop of a multipath route that belongs to this interface. */
static bool read_nexthops(struct way *w, struct rtattr *list, __u32 index)
{
	struct rtnexthop *n = RTA_DATA(list);
	int left = RTA_PAYLOAD(list), len;
	struct rtattr *a;

	for (; RTNH_OK(n, left);
	     left -= RTNH_ALIGN(n->rtnh_len), n = RTNH_NEXT(n)) {
		if ((__u32)n->rtnh_ifindex != index)
			continue;
		w->onlink = n->rtnh_flags & RTNH_F_ONLINK;
		len = n->rtnh_len - RTNH_LENGTH(0);
		for (a = RTNH_DATA(n); RTA_OK(a, len); a = RTA_NEXT(a, len))
			read_router(w, a);
		return true;
	}
	return false;
}

/* selects the routes in a table by interface or by protocol kernel */
struct wanted {
	struct ways *ways;
	__u32 table;
	__u32 index;
	bool own;
};

static void begin_wanted(void *ctx)
{
	begin_ways(((struct wanted *)ctx)->ways);
}

static void read_way(struct way *w, struct rtattr *a, const struct wanted *want)
{
	switch (a->rta_type) {
	case RTA_OIF:
		if (w->type == RTN_UNICAST)
			w->index = number(a);
		break;
	case RTA_PRIORITY:
		w->metric = number(a);
		break;
	case RTA_DST:
		read_ip(&w->to.ip, w->family, RTA_DATA(a));
		w->to.family = w->family;
		break;
	case RTA_PREFSRC:
		read_ip(&w->from, w->family, RTA_DATA(a));
		break;
	case RTA_METRICS:
		w->nmetrics = RTA_PAYLOAD(a);
		if (w->nmetrics > METRICS_MAX)
			w->nmetrics = 0;
		memcpy(w->metrics, RTA_DATA(a), w->nmetrics);
		break;
	case RTA_MULTIPATH:
		if (read_nexthops(w, a, want->index))
			w->index = want->index;
		break;
	default:
		read_router(w, a);
	}
}

static void on_route(void *ctx, struct nlmsghdr *h)
{
	const struct wanted *want = ctx;
	struct rtmsg *r = NLMSG_DATA(h);
	int len = RTM_PAYLOAD(h);
	struct way w = { .family = r->rtm_family,
			 .type = r->rtm_type,
			 .scope = r->rtm_scope,
			 .onlink = r->rtm_flags & RTNH_F_ONLINK,
			 .to = { .len = r->rtm_dst_len } };
	__u32 table = r->rtm_table;
	struct rtattr *a;

	if (r->rtm_flags & RTM_F_CLONED ||
	    (want->own && r->rtm_protocol != RTPROT_KERNEL) ||
	    (!want->own && r->rtm_type != RTN_UNICAST))
		return;
	for (a = RTM_RTA(r); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type == RTA_TABLE)
			table = number(a);
		else
			read_way(&w, a, want);
	}
	if (table == want->table && (want->own || w.index == want->index))
		add_way(want->ways, &w);
}

static bool read_ways(struct ways *ways, int family, __u32 table, __u32 index,
		      bool own)
{
	struct nl_req req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.route)),
		       .nlmsg_type = RTM_GETROUTE },
		.route = { .rtm_family = family },
	};
	struct wanted want = { ways, table, index, own };

	nl_put(&req, RTA_TABLE, &table, sizeof(table));
	if (!own)
		nl_put(&req, RTA_OIF, &index, sizeof(index));
	/* the kernel creates a table when the first route is added */
	if (ask(NETLINK_ROUTE, &req.h,
		&(struct list){ begin_wanted, on_route, &want }))
		return true;
	return errno == ENOENT || nl_absent(errno, family);
}

/* taken: set if a different route already exists in its place */
static bool do_route(int type, __u32 table, const struct way *w, bool *taken)
{
	char what[160], router[INET6_ADDRSTRLEN];
	int err = change_route(type, table, w);

	snprintf(router, sizeof(router), "%s",
		 w->via ? ip_str(&w->router) : "none");
	snprintf(what, sizeof(what),
		 "route %s%s/%u router %s metric %u table %u",
		 w->type == RTN_UNREACHABLE ? "unreachable " : "",
		 w->to.len ? ip_str(&w->to.ip) : "any", w->to.len, router,
		 w->metric, table);
	*taken = type == RTM_NEWROUTE && err == EEXIST;
	/* the interface has just gone down, a notification will follow */
	if (type == RTM_NEWROUTE && (err == ENETDOWN || err == ENODEV))
		return true;
	return log_changed(what, err, w->family, type == RTM_NEWROUTE,
			   LOG_DEBUG);
}

static bool find_way(const struct ways *all, const struct way *w)
{
	size_t i;

	for (i = 0; i < all->n; i++)
		if (!memcmp(&all->list[i], w, sizeof(*w)))
			return true;
	return false;
}

static bool has_address(const struct link *l, int family)
{
	__u32 i;

	for (i = 0; i < l->naddrs; i++)
		if (family_of(&l->addrs[i]) == family)
			return true;
	return false;
}

/* Without an address of the family, no routes are added, because the kernel
 * would choose a source address from another interface.
 */
static bool want_ways(struct ways *want, struct link *l, int family)
{
	bool ok = true;

	want->n = 0;
	if (l->up && has_address(l, family)) {
		if (l->ether)
			ok = read_ways(want, family, RT_TABLE_MAIN, l->index,
				       false);
		else
			add_way(want,
				&(struct way){
					.family = family,
					.type = RTN_UNICAST,
					.index = l->index,
					.scope = family == AF_INET ?
							 RT_SCOPE_LINK :
							 RT_SCOPE_UNIVERSE,
					.metric = family == AF_INET6 ?
							  V6_METRIC :
							  0 });
	}
	if (want->n == ROUTES_MAX)
		want->n--;
	add_way(want, &(struct way){ .family = family,
				     .type = RTN_UNREACHABLE,
				     .metric = LAST_METRIC });
	return ok;
}

static void look_for_router(int i, int family, const struct ways *want)
{
	struct link *l = &links[i];
	int f = family == AF_INET6;
	size_t n;

	for (n = 0; n < want->n &&
		    (want->list[n].type != RTN_UNICAST || want->list[n].to.len);
	     n++)
		;
	if (n < want->n || !l->up || !has_address(l, family)) {
		timer_stop(&routers, &l->no_router[f]);
		l->told_router[f] = false;
	} else if (!l->told_router[f] && !l->no_router[f].at) {
		timer_set(&routers, &l->no_router[f]);
	}
}

static void no_router(struct timer *t)
{
	int i, f;

	for (i = 0; i < OUT_MAX; i++)
		for (f = 0; f < 2; f++) {
			if (t != &links[i].no_router[f])
				continue;
			links[i].told_router[f] = true;
			outbound_log(LOG_WARNING, exits[i].name,
				     "no %s default route through %s",
				     name_of(families[f]), exits[i].oifname);
		}
}

/* The gateway must be reachable before routes can use it. */
static bool update_routes(int i, int family)
{
	static struct ways there, want;
	struct link *l = &links[i];
	__u32 table = exits[i].table;
	bool ok = want_ways(&want, l, family), onward, taken, any = false;
	size_t n;

	if (!read_ways(&there, family, table, l->index, true))
		return false;
	for (onward = false;; onward = true) {
		for (n = 0; n < want.n; n++) {
			if (!want.list[n].via == onward ||
			    find_way(&there, &want.list[n]))
				continue;
			ok &= do_route(RTM_NEWROUTE, table, &want.list[n],
				       &taken);
			any |= taken;
		}
		if (onward)
			break;
	}
	for (n = 0; replaced && n < there.n; n++)
		if (!find_way(&want, &there.list[n]))
			ok &= do_route(RTM_DELROUTE, table, &there.list[n],
				       &taken);
	for (n = 0; replaced && any && n < want.n; n++)
		if (!find_way(&there, &want.list[n]))
			ok &= do_route(RTM_NEWROUTE, table, &want.list[n],
				       &taken);
	look_for_router(i, family, &want);
	return ok;
}

/* Update the maps of the programs. */

static bool publish_exit(__u32 i, const struct exit *e)
{
	struct link *l = &links[i];

	if (!memcmp(&l->published, e, sizeof(*e)))
		return true;
	if (!map_publish(skel->maps.exits, &i, e))
		return false;
	l->published = *e;
	return true;
}

/* Whether this is the first of the outbounds sharing an interface. */
static bool stands_for_link(int i)
{
	int k;

	for (k = 0; k < i; k++)
		if (exits[k].mark &&
		    !strcmp(exits[k].oifname, exits[i].oifname))
			return false;
	return true;
}

static bool publish_link(int i)
{
	struct link *l = &links[i];
	__u8 out = i;

	if (!stands_for_link(i))
		return true;
	if (l->linked == l->index)
		return true;
	if (l->linked)
		unpublish(bpf_map__fd(skel->maps.exit_links), &l->linked);
	l->linked = 0;
	if (l->index && !map_set(skel->maps.exit_links, &l->index, &out))
		return false;
	l->linked = l->index;
	return true;
}

static bool is_among(const struct ip *ip, const struct ip *list, __u32 n)
{
	__u32 i;

	for (i = 0; i < n && memcmp(&list[i], ip, sizeof(*ip)); i++)
		;
	return i < n;
}

/* whether another interface has this address */
static bool on_another_link(const struct ip *ip, __u32 index)
{
	size_t i;

	for (i = 0; i < naddrs; i++)
		if (addrs[i].index != index &&
		    !memcmp(&addrs[i].ip, ip, sizeof(*ip)))
			return true;
	return false;
}

static void drop_held(int fd, struct link *l, __u32 n)
{
	unpublish(fd, &l->held[n]);
	l->held[n] = l->held[--l->nheld];
}

/* Remove the first obsolete address if the list is full. */
static void make_room(int fd, struct link *l)
{
	__u32 n;

	if (l->nheld < ADDRS_OF_EXIT)
		return;
	for (n = 0; is_among(&l->held[n], l->addrs, l->naddrs); n++)
		;
	drop_held(fd, l, n);
}

/* Packets from an address of the interface may only leave through it. An
 * address that has been removed stays in the map until another interface uses
 * it. When it returns, the kernel may reply to packets of old connections
 * before the daemon has processed the notification.
 */
static bool publish_addrs(void)
{
	int fd = bpf_map__fd(skel->maps.exit_addrs);
	struct link *l;
	bool ok = true;
	__u32 n;
	__u8 i;

	/* an address may have moved from one interface to another */
	for (i = 0; i < OUT_MAX; i++) {
		l = &links[i];
		for (n = 0; n < l->nheld;) {
			if (on_another_link(&l->held[n], l->index))
				drop_held(fd, l, n);
			else
				n++;
		}
	}
	for (i = 0; i < OUT_MAX; i++) {
		l = &links[i];
		if (!exits[i].mark || !stands_for_link(i))
			continue;
		for (n = 0; n < l->naddrs; n++) {
			if (is_among(&l->addrs[n], l->held, l->nheld) ||
			    on_another_link(&l->addrs[n], l->index))
				continue;
			make_room(fd, l);
			if (map_set(skel->maps.exit_addrs, &l->addrs[n], &i))
				l->held[l->nheld++] = l->addrs[n];
			else
				ok = false;
		}
	}
	return ok;
}

static bool strict_filter(const char *name)
{
	const char *const names[] = { "all", name };
	char path[80], value = '0';
	bool strict = false;
	unsigned int i;
	FILE *f;

	for (i = 0; i < 2; i++) {
		snprintf(path, sizeof(path),
			 "/proc/sys/net/ipv4/conf/%s/rp_filter", names[i]);
		f = fopen(path, "re");
		if (f && fread(&value, 1, 1, f) == 1) {
			if (value == '2')
				strict = false, i = 2;
			else
				strict |= value == '1';
		}
		if (f)
			fclose(f);
	}
	return strict;
}

static void log_exit(int i)
{
	const struct exit_routing *e = &exits[i];
	struct link *l = &links[i];
	const struct exit *is = &l->published;
	char v4[INET6_ADDRSTRLEN], v6[INET6_ADDRSTRLEN];

	if (!is->ifindex) {
		if (l->told == IN_USE || (starting && l->index)) {
			if (l->told != MISSED)
				outbound_log(
					LOG_WARNING, e->name,
					"%s is down, rejecting connections",
					e->oifname);
			l->told = MISSED;
		}
		l->said = *is;
		l->told_filter = false;
		return;
	}
	/* the interface is up but has no addresses yet */
	if (l->told != IN_USE && is_zero(&is->v4) && is_zero(&is->v6))
		return;
	if (memcmp(&l->said, is, sizeof(*is))) {
		snprintf(v4, sizeof(v4), "%s",
			 is_zero(&is->v4) ? "no IPv4 address" :
					    ip_str(&is->v4));
		snprintf(v6, sizeof(v6), "%s",
			 is_zero(&is->v6) ? "no IPv6 address" :
					    ip_str(&is->v6));
		outbound_log(LOG_INFO, e->name, "using %s, %s, %s", e->oifname,
			     v4, v6);
	}
	l->said = *is;
	l->told = IN_USE;
	if (conf->nlans && !l->told_filter && strict_filter(e->oifname)) {
		outbound_log(
			LOG_WARNING, e->name,
			"rp_filter of %s is 1, replies to LAN hosts will be dropped",
			e->oifname);
		l->told_filter = true;
	}
}

static bool list_links(void)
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

	return ask(NETLINK_ROUTE, &get_links.h,
		   &(struct list){ begin_links, on_link, links }) &&
	       ask(NETLINK_ROUTE, &get_addrs.h,
		   &(struct list){ begin_addrs, on_addr, links });
}

static bool update_exits(void)
{
	struct exit is[OUT_MAX] = {};
	struct link *l;
	bool ok;
	int i, f;

	if (!list_links())
		return false;
	ok = publish_addrs();
	for (i = 0; i < OUT_MAX; i++) {
		l = &links[i];
		if (!exits[i].mark)
			continue;
		if (l->up)
			is[i] = (struct exit){
				.ifindex = l->index,
				.v4 = address_of(l, AF_INET, &l->published.v4),
				.v6 = address_of(l, AF_INET6, &l->published.v6),
			};
		/* disable an interface before, and enable it after, updating
		 * the rest
		 */
		ok &= publish_link(i);
		if (l->published.ifindex != is[i].ifindex)
			ok &= publish_exit(i, &(struct exit){});
		for (f = 0; f < 2; f++)
			ok &= update_routes(i, families[f]);
	}
	ok &= update_rules();
	for (i = 0; i < OUT_MAX; i++) {
		if (!exits[i].mark)
			continue;
		ok &= publish_exit(i, &is[i]);
		log_exit(i);
	}
	return ok;
}

bool exits_any(void)
{
	int i;

	for (i = 0; i < OUT_MAX; i++)
		if (exits[i].mark)
			return true;
	return false;
}

static void exits_changed(struct timer *t)
{
	(void)t;
	timer_stop(&changed, &change);
	timer_stop(&retries, &retrying);
	failed = exits_any() && !update_exits();
	if (failed)
		timer_set(&retries, &retrying);
}

void exits_start(void)
{
	timers_add(&changed);
	timers_add(&retries);
	timers_add(&routers);
	exits_changed(NULL);
}

void exits_lost(void)
{
	timer_set(&changed, &change);
}

static bool link_concerns_exits(struct nlmsghdr *h)
{
	struct ifinfomsg *link = NLMSG_DATA(h);
	int i, len = IFLA_PAYLOAD(h);
	bool concerns = false;
	struct rtattr *a;

	for (i = 0; i < OUT_MAX; i++)
		concerns |= exits[i].mark &&
			    links[i].index == (__u32)link->ifi_index;
	for (a = IFLA_RTA(link); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type != IFLA_IFNAME)
			continue;
		concerns |= conf_in_lan(conf, RTA_DATA(a)) !=
			    in_lans(link->ifi_index);
		for (i = 0; i < OUT_MAX; i++)
			concerns |= exits[i].mark &&
				    !strcmp(exits[i].oifname, RTA_DATA(a));
	}
	return concerns;
}

static bool route_concerns_exits(struct nlmsghdr *h)
{
	struct rtmsg *r = NLMSG_DATA(h);
	bool several = false, concerns = false;
	__u32 table = r->rtm_table, index = 0;
	int i, len = RTM_PAYLOAD(h);
	struct rtattr *a;

	for (a = RTM_RTA(r); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type == RTA_TABLE)
			table = number(a);
		else if (a->rta_type == RTA_OIF)
			index = number(a);
		else if (a->rta_type == RTA_MULTIPATH)
			several = true;
	}
	for (i = 0; i < OUT_MAX; i++) {
		if (!exits[i].mark)
			continue;
		concerns |= h->nlmsg_type == RTM_DELROUTE &&
			    table == exits[i].table;
		concerns |= table == RT_TABLE_MAIN && links[i].ether &&
			    (several || index == links[i].index);
	}
	return concerns;
}

/* Whether a notification may affect one of the interfaces. */
static bool concerns_exits(struct nlmsghdr *h)
{
	switch (h->nlmsg_type) {
	case RTM_NEWLINK:
	case RTM_DELLINK:
		return link_concerns_exits(h);
	case RTM_NEWADDR:
	case RTM_DELADDR:
		/* the name may have been used by one of the interfaces */
	case RTM_DELRULE:
		return true;
	case RTM_NEWROUTE:
	case RTM_DELROUTE:
		return route_concerns_exits(h);
	default:
		return false;
	}
}

void exits_noted(struct nlmsghdr *h)
{
	if (concerns_exits(h))
		exits_lost();
}

/* Removal of the previous configuration. */

static bool is_kept(const struct exit_routing *e, const struct exit_routing *a,
		    const struct exit_routing *b,
		    bool (*same)(const struct exit_routing *x,
				 const struct exit_routing *y))
{
	int i;

	for (i = 0; i < OUT_MAX; i++)
		if ((a && a[i].mark && same(&a[i], e)) ||
		    (b && b[i].mark && same(&b[i], e)))
			return true;
	return false;
}

static bool same_rule(const struct exit_routing *x,
		      const struct exit_routing *y)
{
	return x->priority == y->priority && x->mark == y->mark &&
	       x->table == y->table;
}

static bool same_table(const struct exit_routing *x,
		       const struct exit_routing *y)
{
	return x->table == y->table;
}

static bool same_priority(const struct exit_routing *x,
			  const struct exit_routing *y)
{
	return x->priority == y->priority;
}

/* Keep whatever is still used by another outbound. */
static void take_away(const struct exit_routing *gone,
		      const struct exit_routing *a,
		      const struct exit_routing *b)
{
	static struct selectors there;
	static struct ways ways;
	const struct exit_routing *e;
	struct selector s;
	bool table, priority, taken;
	size_t n;
	int f;

	for (e = gone; e < gone + OUT_MAX; e++) {
		if (!e->mark)
			continue;
		table = !is_kept(e, a, b, same_table);
		priority = !is_kept(e, a, b, same_priority);
		for (f = 0; f < 2; f++) {
			s = by_mark(e, families[f]);
			if (!is_kept(e, a, b, same_rule))
				do_rule(RTM_DELRULE, &s, false);
		}
		read_rules(&there);
		for (n = 0; n < there.n; n++)
			if (is_by_source(&there.list[n], e) &&
			    (there.list[n].table == e->table ? table :
							       priority))
				do_rule(RTM_DELRULE, &there.list[n], false);
		for (f = 0; table && f < 2; f++) {
			read_ways(&ways, families[f], e->table, 0, true);
			for (n = 0; n < ways.n; n++)
				do_route(RTM_DELROUTE, e->table, &ways.list[n],
					 &taken);
		}
	}
}

/* Close all sockets with a mark. */

struct doomed {
	int protocol;
	int closed;
};

static void on_socket(void *ctx, struct nlmsghdr *h)
{
	const struct inet_diag_msg *m = NLMSG_DATA(h);
	struct doomed *d = ctx;
	struct {
		struct nlmsghdr h;
		struct inet_diag_req_v2 r;
	} req = {
		.h = { .nlmsg_len = sizeof(req), .nlmsg_type = SOCK_DESTROY },
		.r = { .sdiag_family = m->idiag_family,
		       .sdiag_protocol = d->protocol,
		       .idiag_states = ~0U,
		       .id = m->id },
	};

	d->closed += !nl_request(NETLINK_SOCK_DIAG, &req.h);
}

static void close_sockets(const struct exit_routing *e)
{
	static const int protocols[] = { IPPROTO_TCP, IPPROTO_UDP };
	struct {
		struct nlmsghdr h;
		struct inet_diag_req_v2 r;
		struct rtattr a;
		struct inet_diag_bc_op op;
		struct inet_diag_markcond cond;
	} req = {
		.h = { .nlmsg_len = sizeof(req),
		       .nlmsg_type = SOCK_DIAG_BY_FAMILY },
		/* sockets in TIME_WAIT do not send */
		.r = { .idiag_states = ~(1U << TCP_TIME_WAIT) },
		.a = { .rta_len = RTA_LENGTH(sizeof(req.op) + sizeof(req.cond)),
		       .rta_type = INET_DIAG_REQ_BYTECODE },
		.op = { .code = INET_DIAG_BC_MARK_COND,
			.yes = sizeof(req.op) + sizeof(req.cond),
			.no = sizeof(req.op) + sizeof(req.cond) + 4 },
		.cond = { .mark = e->mark, .mask = ~0U },
	};
	struct doomed d = {};
	unsigned int i;

	for (i = 0; i < 4; i++) {
		req.r.sdiag_family = families[i / 2];
		d.protocol = protocols[i % 2];
		req.r.sdiag_protocol = d.protocol;
		if (!ask(NETLINK_SOCK_DIAG, &req.h,
			 &(struct list){ NULL, on_socket, &d }))
			outbound_log(LOG_WARNING, e->name,
				     "failed to list sockets: %s",
				     strerror(errno));
	}
	if (d.closed)
		outbound_log(LOG_INFO, e->name, "closed %d connection%s",
			     d.closed, d.closed == 1 ? "" : "s");
}

/* whether two configurations route packets identically */
bool exits_same(const struct exit_routing *a, const struct exit_routing *b)
{
	return a->mark == b->mark && a->table == b->table &&
	       !memcmp(a->name, b->name, sizeof(a->name)) &&
	       !strcmp(a->oifname, b->oifname);
}

void exits_set(const struct exit_routing *are, const struct exit_routing *were)
{
	memcpy(exits, are, sizeof(exits));
	memcpy(before, were, sizeof(before));
}

void exits_replaced(void)
{
	int i;

	/* The sockets can no longer send, because their gen is invalid. */
	for (i = 0; i < OUT_MAX; i++)
		if (before[i].mark && (!exits_same(&before[i], &exits[i]) ||
				       before[i].gen != exits[i].gen))
			close_sockets(&before[i]);
	take_away(before, exits, NULL);
	memset(before, 0, sizeof(before));
	replaced = true;
	exits_lost();
}

void exits_forget(const struct exit_routing *were)
{
	take_away(were, exits, before);
}

void exits_remove(void)
{
	struct exit_routing was[OUT_MAX];
	__u32 i;

	for (i = 0; i < OUT_MAX; i++) {
		if (!exits[i].mark)
			continue;
		publish_exit(i, &(struct exit){});
		close_sockets(&exits[i]);
	}
	memcpy(was, exits, sizeof(was));
	memset(exits, 0, sizeof(exits));
	take_away(was, NULL, NULL);
	take_away(before, NULL, NULL);
}
