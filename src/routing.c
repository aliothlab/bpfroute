// SPDX-License-Identifier: GPL-2.0-or-later
/* Policy routing rules and routes. The existing ones are read and compared with
 * the desired ones, so lost or reordered notifications do no harm, and whatever
 * others have removed is added again.
 *
 * All of them use protocol kernel, because systemd-networkd removes rules and
 * routes of other protocols.
 */
#define pr_fmt(...) "net: " __VA_ARGS__
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/fib_rules.h>
#include <linux/rtnetlink.h>
#include "address.h"
#include "map.h"
#include "nl.h"
#include "routing.h"
#include "lib/array.h"
#include "lib/log.h"

static const int families[] = { AF_INET, AF_INET6 };

static struct routing current, previous;
/* a failure has been logged and is not repeated on every retry */
static bool failed;

const char *family_name(int family)
{
	return family == AF_INET ? "IPv4" : "IPv6";
}

/* Ownership. Rules and routes of protocol kernel belong to a configuration if
 * they use its priorities and tables.
 */

static bool is_configured(const struct routing *r)
{
	return r->priority;
}

static bool owns_table(const struct routing *r, __u32 table)
{
	int i;

	for (i = 0; i <= OUT_MAX; i++)
		if (r->paths[i].mark && r->paths[i].table == table)
			return true;
	return false;
}

static bool has_path(const struct routing *r, __u32 mark, __u32 table)
{
	int i;

	for (i = 0; i <= OUT_MAX; i++)
		if (r->paths[i].mark == mark && r->paths[i].table == table)
			return true;
	return false;
}

static bool owns_rule(const struct routing *r, const struct ip_rule *is)
{
	if (!is_configured(r))
		return false;
	if (is->mark)
		return is->priority == r->priority &&
		       has_path(r, is->mark, is->table);
	return is->priority == r->priority + 1 && is->from.len &&
	       (is->table == RT_TABLE_MAIN || owns_table(r, is->table));
}

/* Reading */

static __u32 number(const struct rtattr *a)
{
	__u32 n = 0;

	memcpy(&n, RTA_DATA(a), RTA_PAYLOAD(a) < 4 ? RTA_PAYLOAD(a) : 4);
	return n;
}

void policy_add_rule(struct policy *p, const struct ip_rule *r)
{
	*array_push(p->rules, p->nrules) = *r;
}

void policy_add_route(struct policy *p, const struct ip_route *r)
{
	*array_push(p->routes, p->nroutes) = *r;
}

bool policy_has_rule(const struct policy *p, const struct ip_rule *r)
{
	size_t i;

	for (i = 0; i < p->nrules; i++)
		if (!memcmp(&p->rules[i], r, sizeof(*r)))
			return true;
	return false;
}

static bool has_route(const struct policy *p, const struct ip_route *r)
{
	size_t i;

	for (i = 0; i < p->nroutes; i++)
		if (!memcmp(&p->routes[i], r, sizeof(*r)))
			return true;
	return false;
}

static void begin_rules(void *ctx)
{
	((struct policy *)ctx)->nrules = 0;
}

static void read_prefix(struct prefix *p, int family, __u32 len,
			const struct rtattr *a)
{
	nl_read_ip(&p->ip, family, a);
	p->len = len;
	p->family = family;
}

static void on_rule(void *ctx, struct nlmsghdr *h)
{
	struct fib_rule_hdr *r = NLMSG_DATA(h);
	int len = h->nlmsg_len - NLMSG_LENGTH(sizeof(*r));
	struct rtattr *a = (void *)((char *)r + NLMSG_ALIGN(sizeof(*r)));
	struct ip_rule is = { .family = r->family, .table = r->table };
	__u32 protocol = 0;

	for (; RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		switch (a->rta_type) {
		case FRA_PRIORITY:
			is.priority = number(a);
			break;
		case FRA_FWMARK:
			is.mark = number(a);
			break;
		case FRA_TABLE:
			is.table = number(a);
			break;
		case FRA_PROTOCOL:
			protocol = number(a);
			break;
		case FRA_SRC:
			read_prefix(&is.from, r->family, r->src_len, a);
			break;
		case FRA_DST:
			read_prefix(&is.to, r->family, r->dst_len, a);
			break;
		default:
			break;
		}
	}
	if (protocol == RTPROT_KERNEL && r->action == FR_ACT_TO_TBL)
		policy_add_rule(ctx, &is);
}

static bool read_rules(struct policy *there)
{
	struct {
		struct nlmsghdr h;
		struct fib_rule_hdr r;
	} req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.r)),
		       .nlmsg_type = RTM_GETRULE },
	};

	return nl_walk(NETLINK_ROUTE, &req.h,
		       &(struct nl_walker){ begin_rules, on_rule, there });
}

/* Which routes of a table to read: those using an interface, or those of
 * protocol kernel if index is 0. They are added after the first n.
 */
struct selection {
	struct policy *policy;
	size_t n;
	__u32 table;
	__u32 index;
};

static void begin_routes(void *ctx)
{
	struct selection *s = ctx;

	s->policy->nroutes = s->n;
}

static void read_router(struct ip_route *r, const struct rtattr *a)
{
	const struct rtvia *via = RTA_DATA(a);

	if (a->rta_type == RTA_GATEWAY) {
		r->via = r->family;
		nl_read_ip(&r->router, r->family, a);
	} else if (a->rta_type == RTA_VIA) {
		r->via = via->rtvia_family;
		nl_copy_ip(&r->router, r->via, via->rtvia_addr);
	}
}

/* Use the nexthop of a multipath route that belongs to this interface. */
static void read_nexthops(struct ip_route *r, struct rtattr *list, __u32 index)
{
	struct rtnexthop *n = RTA_DATA(list);
	int left = RTA_PAYLOAD(list), len;
	struct rtattr *a;

	for (; RTNH_OK(n, left);
	     left -= RTNH_ALIGN(n->rtnh_len), n = RTNH_NEXT(n)) {
		if ((__u32)n->rtnh_ifindex != index)
			continue;
		r->index = index;
		r->onlink = n->rtnh_flags & RTNH_F_ONLINK;
		len = n->rtnh_len - RTNH_LENGTH(0);
		for (a = RTNH_DATA(n); RTA_OK(a, len); a = RTA_NEXT(a, len))
			read_router(r, a);
		return;
	}
}

static void read_metrics(struct ip_route *r, const struct rtattr *a)
{
	if (RTA_PAYLOAD(a) > METRICS_MAX)
		return;
	r->nmetrics = RTA_PAYLOAD(a);
	memcpy(r->metrics, RTA_DATA(a), r->nmetrics);
}

/* The kernel reports lo as the interface of an unreachable IPv6 route. */
static void read_route(struct ip_route *r, struct rtattr *a, __u32 index)
{
	switch (a->rta_type) {
	case RTA_TABLE:
		r->table = number(a);
		break;
	case RTA_OIF:
		if (r->type != RTN_UNREACHABLE)
			r->index = number(a);
		break;
	case RTA_PRIORITY:
		r->metric = number(a);
		break;
	case RTA_DST:
		read_prefix(&r->to, r->family, r->to.len, a);
		break;
	case RTA_PREFSRC:
		nl_read_ip(&r->from, r->family, a);
		break;
	case RTA_METRICS:
		read_metrics(r, a);
		break;
	case RTA_MULTIPATH:
		read_nexthops(r, a, index);
		break;
	default:
		read_router(r, a);
	}
}

static void on_route(void *ctx, struct nlmsghdr *h)
{
	const struct selection *s = ctx;
	struct rtmsg *r = NLMSG_DATA(h);
	int len = RTM_PAYLOAD(h);
	struct ip_route is = { .family = r->rtm_family,
			       .type = r->rtm_type,
			       .scope = r->rtm_scope,
			       .onlink = r->rtm_flags & RTNH_F_ONLINK,
			       .table = r->rtm_table,
			       .to = { .len = r->rtm_dst_len } };
	struct rtattr *a;

	if (r->rtm_flags & RTM_F_CLONED ||
	    (s->index ? r->rtm_type != RTN_UNICAST :
			r->rtm_protocol != RTPROT_KERNEL))
		return;
	for (a = RTM_RTA(r); RTA_OK(a, len); a = RTA_NEXT(a, len))
		read_route(&is, a, s->index);
	if (is.table == s->table && (!s->index || is.index == s->index))
		policy_add_route(s->policy, &is);
}

bool routing_read(struct policy *p, int family, __u32 table, __u32 index)
{
	struct nl_req req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.route)),
		       .nlmsg_type = RTM_GETROUTE },
		.route = { .rtm_family = family },
	};
	struct selection s = { p, p->nroutes, table, index };

	nl_put(&req, RTA_TABLE, &table, sizeof(table));
	if (index)
		nl_put(&req, RTA_OIF, &index, sizeof(index));
	/* the kernel creates a table when the first route is added */
	if (nl_walk(NETLINK_ROUTE, &req.h,
		    &(struct nl_walker){ begin_routes, on_route, &s }))
		return true;
	return errno == ENOENT || nl_absent(errno, family);
}

/* Read the rules, and the routes in the tables of a configuration. */
static bool read_policy(struct policy *there, const struct routing *r)
{
	bool ok = read_rules(there);
	int i, f;

	there->nroutes = 0;
	for (i = 0; i <= OUT_MAX; i++)
		for (f = 0; r->paths[i].mark && f < 2; f++)
			ok &= routing_read(there, families[f],
					   r->paths[i].table, 0);
	return ok;
}

/* Changes */

static int change_rule(int type, int flags, const struct ip_rule *r)
{
	struct nl_req req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.rule)),
		       .nlmsg_type = type,
		       .nlmsg_flags = flags },
		.rule = { .family = r->family,
			  .action = FR_ACT_TO_TBL,
			  .src_len = r->from.len,
			  .dst_len = r->to.len },
	};
	__u8 protocol = RTPROT_KERNEL;

	nl_put(&req, FRA_PRIORITY, &r->priority, sizeof(r->priority));
	nl_put(&req, FRA_TABLE, &r->table, sizeof(r->table));
	nl_put(&req, FRA_PROTOCOL, &protocol, sizeof(protocol));
	if (r->mark)
		nl_put(&req, FRA_FWMARK, &r->mark, sizeof(r->mark));
	if (r->from.len)
		nl_put_ip(&req, FRA_SRC, &r->from.ip);
	if (r->to.len)
		nl_put_ip(&req, FRA_DST, &r->to.ip);
	return nl_request(NETLINK_ROUTE, &req.h);
}

static int change_route(int type, int flags, const struct ip_route *r)
{
	struct nl_req req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.route)),
		       .nlmsg_type = type,
		       .nlmsg_flags = flags },
		.route = { .rtm_family = r->family,
			   .rtm_dst_len = r->to.len,
			   .rtm_protocol = RTPROT_KERNEL,
			   .rtm_scope = r->scope,
			   .rtm_type = r->type,
			   .rtm_flags = r->onlink ? RTNH_F_ONLINK : 0 },
	};
	struct {
		__u16 family;
		__u8 ip[16];
	} via = { .family = AF_INET6 };

	nl_put(&req, RTA_TABLE, &r->table, sizeof(r->table));
	nl_put(&req, RTA_PRIORITY, &r->metric, sizeof(r->metric));
	if (r->to.len)
		nl_put_ip(&req, RTA_DST, &r->to.ip);
	if (r->index)
		nl_put(&req, RTA_OIF, &r->index, sizeof(r->index));
	if (r->via == r->family) {
		nl_put_ip(&req, RTA_GATEWAY, &r->router);
	} else if (r->via) {
		memcpy(via.ip, &r->router, sizeof(via.ip));
		nl_put(&req, RTA_VIA, &via, sizeof(via));
	}
	if (!is_zero(&r->from))
		nl_put_ip(&req, RTA_PREFSRC, &r->from);
	if (r->nmetrics)
		nl_put(&req, RTA_METRICS, r->metrics, r->nmetrics);
	return nl_request(NETLINK_ROUTE, &req.h);
}

/* lasting: added once and only changed by others, so each change is logged */
struct change {
	char what[200];
	int family;
	bool add;
	bool lasting;
};

static bool log_change(const struct change *c, int err)
{
	const char *ip = family_name(c->family);

	if (nl_absent(err, c->family))
		return true;
	if (err && c->add) {
		log_line(
			failed ? LOG_DEBUG : LOG_WARNING,
			pr_fmt("%s %s: failed to add: %s, retrying every %d s"),
			ip, c->what, strerror(err), NET_RETRY);
		return false;
	}
	if (err) {
		log_line(failed ? LOG_DEBUG : LOG_WARNING,
			 pr_fmt("%s %s: failed to remove: %s"), ip, c->what,
			 strerror(err));
		return false;
	}
	if (c->lasting && c->add && !starting)
		pr_ratelimited(LOG_NOTICE, "%s %s: was removed, restored", ip,
			       c->what);
	else
		log_line(c->lasting ? LOG_INFO : LOG_DEBUG, pr_fmt("%s %s: %s"),
			 ip, c->what, c->add ? "added" : "removed");
	return true;
}

/* The format of ip(8). */
static bool do_rule(int type, int flags, const struct ip_rule *r)
{
	struct change c = { .family = r->family,
			    .add = type == RTM_NEWRULE,
			    .lasting = r->mark };
	char from[INET6_ADDRSTRLEN], to[INET6_ADDRSTRLEN] = "all";

	if (r->to.len)
		ip_text(to, &r->to.ip);
	if (r->mark)
		snprintf(c.what, sizeof(c.what),
			 "rule priority %u fwmark %#x lookup %u", r->priority,
			 r->mark, r->table);
	else
		snprintf(c.what, sizeof(c.what),
			 "rule priority %u from %s to %s/%u lookup %u",
			 r->priority, ip_text(from, &r->from.ip), to, r->to.len,
			 r->table);
	return log_change(&c, change_rule(type, flags, r));
}

static bool do_route(int type, int flags, const struct ip_route *r)
{
	struct change c = { .family = r->family,
			    .add = type == RTM_NEWROUTE,
			    .lasting = r->type == RTN_LOCAL &&
				       r->index == LOOPBACK_IFINDEX };
	char dev[IF_NAMESIZE] = "", to[INET6_ADDRSTRLEN + 4] = "default";
	char router[INET6_ADDRSTRLEN];
	int err = change_route(type, flags, r);

	/* the interface has just gone down, a notification will follow */
	if (c.add && !c.lasting && (err == ENETDOWN || err == ENODEV))
		return true;
	if (r->to.len)
		snprintf(to, sizeof(to), "%s/%u", ip_str(&r->to.ip), r->to.len);
	snprintf(c.what, sizeof(c.what), "route %s%s%s%s%s%s table %u",
		 r->type == RTN_LOCAL	    ? "local " :
		 r->type == RTN_UNREACHABLE ? "unreachable " :
					      "",
		 to, r->via ? " via " : "",
		 r->via ? ip_text(router, &r->router) : "",
		 r->index ? " dev " : "",
		 r->index ? if_indextoname(r->index, dev) ?: "?" : "",
		 r->table);
	return log_change(&c, err);
}

/* Comparing */

void routing_set(const struct routing *now, const struct routing *before)
{
	current = *now;
	previous = *before;
}

/* Rules with a destination must precede the others, because all of them have
 * the same priority, and the kernel uses the one added first. Add the existing
 * others again and delete the first copy of each.
 */
static bool move_behind(const struct policy *there, __u32 family)
{
	const struct ip_rule *r;
	bool ok = true;
	size_t i;

	for (i = 0; i < there->nrules; i++) {
		r = &there->rules[i];
		if (r->family == family && r->from.len && !r->to.len &&
		    owns_rule(&current, r))
			ok &= do_rule(RTM_NEWRULE, NLM_F_CREATE, r) &&
			      do_rule(RTM_DELRULE, 0, r);
	}
	return ok;
}

static bool add_rules(const struct policy *want, const struct policy *there)
{
	bool ok = true, move[2] = {};
	const struct ip_rule *r;
	size_t i;

	for (i = 0; i < want->nrules; i++) {
		r = &want->rules[i];
		if (policy_has_rule(there, r))
			continue;
		ok &= do_rule(RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, r);
		move[r->family == AF_INET6] |= r->to.len;
	}
	for (i = 0; i < 2; i++)
		if (move[i])
			ok &= move_behind(there, families[i]);
	return ok;
}

/* A gateway must be reachable before routes can use it. Routes are replaced in
 * place, unless the programs of the previous configuration may need them.
 */
static bool add_routes(const struct policy *want, const struct policy *there)
{
	const int how = is_configured(&previous) ? NLM_F_EXCL : NLM_F_REPLACE;
	const struct ip_route *r;
	bool ok = true;
	size_t i;
	int via;

	for (via = 0; via < 2; via++)
		for (i = 0; i < want->nroutes; i++) {
			r = &want->routes[i];
			if (!r->via == !via && !has_route(there, r))
				ok &= do_route(RTM_NEWROUTE, NLM_F_CREATE | how,
					       r);
		}
	return ok;
}

static bool remove_others(const struct policy *want, const struct policy *there)
{
	bool ok = true;
	size_t i;

	for (i = 0; i < there->nrules; i++)
		if (owns_rule(&current, &there->rules[i]) &&
		    !policy_has_rule(want, &there->rules[i]))
			ok &= do_rule(RTM_DELRULE, 0, &there->rules[i]);
	for (i = 0; i < there->nroutes; i++)
		if (!has_route(want, &there->routes[i]))
			ok &= do_route(RTM_DELROUTE, 0, &there->routes[i]);
	return ok;
}

bool routing_apply(const struct policy *want)
{
	static struct policy there;
	bool ok = read_policy(&there, &current);

	if (ok) {
		ok = add_routes(want, &there);
		ok &= add_rules(want, &there);
		if (!is_configured(&previous))
			ok &= remove_others(want, &there);
	} else {
		pr_ratelimited(LOG_WARNING,
			       "failed to read routes: %s, retrying every %d s",
			       strerror(errno), NET_RETRY);
	}
	failed = !ok;
	return ok;
}

void routing_forget(const struct routing *gone)
{
	static struct policy there;
	const struct ip_rule *r;
	size_t i;

	if (!is_configured(gone) || !read_policy(&there, gone))
		return;
	for (i = 0; i < there.nrules; i++) {
		r = &there.rules[i];
		if (owns_rule(gone, r) && !owns_rule(&current, r) &&
		    !owns_rule(&previous, r))
			do_rule(RTM_DELRULE, 0, r);
	}
	for (i = 0; i < there.nroutes; i++)
		if (!owns_table(&current, there.routes[i].table) &&
		    !owns_table(&previous, there.routes[i].table))
			do_route(RTM_DELROUTE, 0, &there.routes[i]);
}

bool routing_lost(struct nlmsghdr *h)
{
	struct rtmsg *r = NLMSG_DATA(h);
	int len = RTM_PAYLOAD(h);
	struct rtattr *a;
	__u32 table;

	if (h->nlmsg_type == RTM_DELRULE)
		return true;
	if (h->nlmsg_type != RTM_DELROUTE)
		return false;
	table = r->rtm_table;
	for (a = RTM_RTA(r); RTA_OK(a, len); a = RTA_NEXT(a, len))
		if (a->rta_type == RTA_TABLE)
			table = number(a);
	return owns_table(&current, table);
}
