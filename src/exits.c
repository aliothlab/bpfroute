// SPDX-License-Identifier: GPL-2.0-or-later
/* Outbounds bound to an interface. Each has a mark and a routing table selected
 * by it. The table contains the routes through the interface, if it is
 * available, and an unreachable route with a lower priority, so that the lookup
 * never continues with the main table. Packets that already have the address of
 * the interface use the same table, or the main table if they are sent to a
 * LAN.
 */
#define pr_fmt(...) "net: " __VA_ARGS__
#include <net/if.h>
#include <net/if_arp.h>
#include <stdio.h>
#include <string.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <linux/rtnetlink.h>
#include <bpf/libbpf.h>
#include "address.h"
#include "conf.h"
#include "exits.h"
#include "map.h"
#include "publish.h"
#include "lib/loop.h"

#define LAST_METRIC 0xffffffffu
/* default metric of IPv6 routes */
#define V6_METRIC 1024
/* The default route may arrive shortly after the address. No warning is logged
 * during this time.
 */
#define ROUTER_DELAY 2

static const int families[] = { AF_INET, AF_INET6 };

enum { NEVER_SEEN, IN_USE, MISSED };

/* State of the interface of an outbound. is: what the programs should know.
 * linked, held and published: the interface index, its addresses and is, as
 * currently stored in the maps. told and said: what was last logged. no_router:
 * since when an Ethernet interface has had no default route, by family.
 */
struct exit_state {
	__u32 index;
	bool up;
	bool ether;
	struct exit is;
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

static struct path exits[OUT_MAX];
static __u32 priority;
static struct exit_state states[OUT_MAX];
static void no_router(struct timer *t);
/* delay before a missing default route is reported */
static struct timers routers = { .ms = ROUTER_DELAY * 1000, .fire = no_router };

static __u32 bits_of(int family)
{
	return family == AF_INET ? 32 : 128;
}

/* whether the interface has an address that other hosts can use */
static bool has_address(const struct exit_state *e, int family)
{
	return !is_zero(family == AF_INET ? &e->is.v4 : &e->is.v6);
}

/* Policy */

static struct prefix prefix_of(const struct ip *ip, __u32 len)
{
	struct prefix p = { *ip, len, ip_family(ip) };
	__u32 i, first = p.family == AF_INET ? 96 : 0;

	for (i = first + len; i < 128; i++)
		p.ip.a[i / 32] &= ~htonl(1u << (31 - i % 32));
	return p;
}

static bool is_lan(const struct netstate *now, __u32 index)
{
	const struct net_link *l = netstate_link(now, index);

	return l && l->type == ARPHRD_ETHER && conf_in_lan(conf, l->name);
}

/* Use the main table for packets to a LAN, and the table of the outbound for
 * all others. All of these rules have the same priority, and the kernel uses
 * the one added first.
 */
static void add_rules_from(struct policy *want, const struct netstate *now,
			   const struct path *e, const struct ip *ip)
{
	const int family = ip_family(ip);
	struct ip_rule r = {
		.family = family,
		.priority = priority + 1,
		.table = RT_TABLE_MAIN,
		.from = { *ip, bits_of(family), family },
	};
	const struct net_addr *a;
	size_t i;

	for (i = 0; i < now->naddrs; i++) {
		a = &now->addrs[i];
		if (ip_family(&a->to) != family || is_link_local(&a->to) ||
		    !a->len || !is_lan(now, a->index))
			continue;
		r.to = prefix_of(&a->to, a->len);
		if (!policy_has_rule(want, &r))
			policy_add_rule(want, &r);
	}
	r.to = (struct prefix){};
	r.table = e->table;
	policy_add_rule(want, &r);
}

static void add_rules(struct policy *want, const struct netstate *now, int i)
{
	size_t n;

	for (n = 0; n < now->naddrs; n++)
		if (states[i].index && now->addrs[n].index == states[i].index &&
		    !is_link_local(&now->addrs[n].ip))
			add_rules_from(want, now, &exits[i], &now->addrs[n].ip);
}

static void no_router(struct timer *t)
{
	int i, f;

	for (i = 0; i < OUT_MAX; i++)
		for (f = 0; f < 2; f++) {
			if (t != &states[i].no_router[f])
				continue;
			states[i].told_router[f] = true;
			outbound_log(LOG_WARNING, exits[i].name,
				     "no %s default route through %s",
				     family_name(families[f]),
				     exits[i].oifname);
		}
}

static void look_for_router(struct exit_state *e, int f, bool found)
{
	if (found || !e->up || !has_address(e, families[f])) {
		timer_stop(&routers, &e->no_router[f]);
		e->told_router[f] = false;
	} else if (!e->told_router[f] && !e->no_router[f].at) {
		timer_set(&routers, &e->no_router[f]);
	}
}

/* Without an address of the family, no routes are added, because the kernel
 * would choose a source address from another interface. Routes of an Ethernet
 * interface are copied from the main table.
 */
static bool add_routes(struct policy *want, int i, int f)
{
	struct exit_state *e = &states[i];
	const int family = families[f];
	const __u32 table = exits[i].table;
	size_t n = want->nroutes;
	bool ok = true, found = false;

	if (e->up && e->ether && has_address(e, family))
		ok = routing_read(want, family, RT_TABLE_MAIN, e->index);
	else if (e->up && has_address(e, family))
		policy_add_route(
			want,
			&(struct ip_route){
				.family = family,
				.type = RTN_UNICAST,
				.index = e->index,
				.scope = family == AF_INET ? RT_SCOPE_LINK :
							     RT_SCOPE_UNIVERSE,
				.metric = family == AF_INET6 ? V6_METRIC : 0 });
	for (; n < want->nroutes; n++) {
		want->routes[n].table = table;
		found |= !want->routes[n].to.len;
	}
	look_for_router(e, f, found);
	policy_add_route(want, &(struct ip_route){ .table = table,
						   .family = family,
						   .type = RTN_UNREACHABLE,
						   .metric = LAST_METRIC });
	return ok;
}

bool exits_add_policy(struct policy *want, const struct netstate *now)
{
	bool ok = true;
	int i, f;

	for (i = 0; i < OUT_MAX; i++) {
		if (!exits[i].mark)
			continue;
		for (f = 0; f < 2; f++) {
			policy_add_rule(
				want,
				&(struct ip_rule){ .family = families[f],
						   .priority = priority,
						   .mark = exits[i].mark,
						   .table = exits[i].table });
			ok &= add_routes(want, i, f);
		}
		add_rules(want, now, i);
	}
	return ok;
}

/* Maps of the programs */

static bool publish_exit(__u32 i, const struct exit *is)
{
	struct exit_state *e = &states[i];

	if (!memcmp(&e->published, is, sizeof(*is)))
		return true;
	if (!map_publish(skel->maps.exits, &i, is))
		return false;
	e->published = *is;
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
	struct exit_state *e = &states[i];
	__u8 out = i;

	if (!stands_for_link(i) || e->linked == e->index)
		return true;
	if (e->linked)
		unpublish(bpf_map__fd(skel->maps.exit_links), &e->linked);
	e->linked = 0;
	if (e->index && !map_set(skel->maps.exit_links, &e->index, &out))
		return false;
	e->linked = e->index;
	return true;
}

/* whether an interface has this address, or another one if other is set */
static bool has_ip(const struct netstate *now, const struct ip *ip, __u32 index,
		   bool other)
{
	const struct net_addr *a = now->addrs;
	size_t i;

	bool same;

	for (i = 0; i < now->naddrs; i++, a++) {
		same = a->index == index;
		if (same != other && !memcmp(&a->ip, ip, sizeof(*ip)))
			return true;
	}
	return false;
}

static bool is_held(const struct exit_state *e, const struct ip *ip)
{
	__u32 n;

	for (n = 0; n < e->nheld; n++)
		if (!memcmp(&e->held[n], ip, sizeof(*ip)))
			return true;
	return false;
}

static void drop_held(struct exit_state *e, __u32 n)
{
	unpublish(bpf_map__fd(skel->maps.exit_addrs), &e->held[n]);
	e->held[n] = e->held[--e->nheld];
}

/* Add an address. If the list is full, one that no longer exists is removed.
 */
static bool hold(const struct netstate *now, int i, const struct ip *ip)
{
	struct exit_state *e = &states[i];
	const __u8 out = i;
	__u32 n;

	if (is_held(e, ip) || has_ip(now, ip, e->index, true))
		return true;
	for (n = 0; e->nheld == ADDRS_OF_EXIT && n < e->nheld; n++)
		if (!has_ip(now, &e->held[n], e->index, false))
			drop_held(e, n);
	if (e->nheld == ADDRS_OF_EXIT)
		return true;
	if (!map_set(skel->maps.exit_addrs, ip, &out))
		return false;
	e->held[e->nheld++] = *ip;
	return true;
}

/* Packets from an address of the interface may only leave through it. An
 * address that has been removed stays in the map until another interface uses
 * it. When it returns, the kernel may reply to packets of old connections
 * before the daemon has processed the notification.
 */
static bool publish_addrs(const struct netstate *now)
{
	struct exit_state *e;
	bool ok = true;
	size_t n;
	int i;

	/* an address may have moved from one interface to another */
	for (e = states; e < states + OUT_MAX; e++)
		for (n = e->nheld; n-- > 0;)
			if (has_ip(now, &e->held[n], e->index, true))
				drop_held(e, n);
	for (i = 0; i < OUT_MAX; i++) {
		if (!exits[i].mark || !states[i].index || !stands_for_link(i))
			continue;
		for (n = 0; n < now->naddrs; n++)
			if (now->addrs[n].index == states[i].index &&
			    !is_link_local(&now->addrs[n].ip))
				ok &= hold(now, i, &now->addrs[n].ip);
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

static void log_down(int i)
{
	struct exit_state *e = &states[i];

	if (e->told == IN_USE || (starting && e->index && e->told != MISSED)) {
		outbound_log(LOG_WARNING, exits[i].name,
			     "%s is down, rejecting connections",
			     exits[i].oifname);
		e->told = MISSED;
	}
	e->said = e->published;
	e->told_filter = false;
}

static void log_exit(int i)
{
	struct exit_state *e = &states[i];
	const struct exit *is = &e->published;
	char v4[INET6_ADDRSTRLEN], v6[INET6_ADDRSTRLEN];

	if (!is->ifindex) {
		log_down(i);
		return;
	}
	/* the interface is up but has no addresses yet */
	if (e->told != IN_USE && is_zero(&is->v4) && is_zero(&is->v6))
		return;
	if (memcmp(&e->said, is, sizeof(*is)))
		outbound_log(LOG_INFO, exits[i].name, "using %s, %s, %s",
			     exits[i].oifname,
			     is_zero(&is->v4) ? "no IPv4 address" :
						ip_text(v4, &is->v4),
			     is_zero(&is->v6) ? "no IPv6 address" :
						ip_text(v6, &is->v6));
	e->said = *is;
	e->told = IN_USE;
	if (conf->nlans && !e->told_filter && strict_filter(exits[i].oifname)) {
		outbound_log(
			LOG_WARNING, exits[i].name,
			"rp_filter of %s is 1, replies to LAN hosts will be dropped",
			exits[i].oifname);
		e->told_filter = true;
	}
}

/* Keep the current address as long as it exists. */
static struct ip choose_address(const struct netstate *now, __u32 index,
				int family, const struct ip *used)
{
	if (!is_zero(used) && has_ip(now, used, index, false))
		return *used;
	return netstate_address(now, index, family);
}

static void find_interface(const struct netstate *now, int i)
{
	const __u32 carries = IFF_UP | IFF_RUNNING;
	const struct net_link *l = netstate_link_named(now, exits[i].oifname);
	struct exit_state *e = &states[i];

	e->index = l ? l->index : 0;
	e->up = l && (l->flags & carries) == carries;
	e->ether = l && l->type == ARPHRD_ETHER;
	e->is = (struct exit){};
	if (e->up)
		e->is = (struct exit){
			.ifindex = l->index,
			.v4 = choose_address(now, l->index, AF_INET,
					     &e->published.v4),
			.v6 = choose_address(now, l->index, AF_INET6,
					     &e->published.v6),
		};
}

bool exits_update(const struct netstate *now)
{
	bool ok;
	int i;

	for (i = 0; i < OUT_MAX; i++)
		if (exits[i].mark)
			find_interface(now, i);
	ok = publish_addrs(now);
	for (i = 0; i < OUT_MAX; i++) {
		if (!exits[i].mark)
			continue;
		ok &= publish_link(i);
		if (states[i].published.ifindex != states[i].is.ifindex)
			ok &= publish_exit(i, &(struct exit){});
	}
	return ok;
}

bool exits_publish(void)
{
	bool ok = true;
	int i;

	for (i = 0; i < OUT_MAX; i++) {
		if (!exits[i].mark)
			continue;
		ok &= publish_exit(i, &states[i].is);
		log_exit(i);
	}
	return ok;
}

bool exits_use_route(struct nlmsghdr *h)
{
	struct rtmsg *r = NLMSG_DATA(h);
	int i, len = RTM_PAYLOAD(h);
	bool several = false;
	struct rtattr *a;
	__u32 index = 0;

	if (r->rtm_table != RT_TABLE_MAIN)
		return false;
	for (a = RTM_RTA(r); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type == RTA_OIF)
			memcpy(&index, RTA_DATA(a), sizeof(index));
		else if (a->rta_type == RTA_MULTIPATH)
			several = true;
	}
	for (i = 0; i < OUT_MAX; i++)
		if (exits[i].mark && states[i].ether &&
		    (several || index == states[i].index))
			return true;
	return false;
}

/* whether two configurations route packets identically */
bool exits_same(const struct path *a, const struct path *b)
{
	return a->mark == b->mark && a->table == b->table &&
	       !memcmp(a->name, b->name, sizeof(a->name)) &&
	       !strcmp(a->oifname, b->oifname);
}

void exits_withdraw(void)
{
	int i;

	for (i = 0; i < OUT_MAX; i++)
		if (exits[i].mark)
			publish_exit(i, &(struct exit){});
}

void exits_set(const struct routing *now)
{
	timers_add(&routers);
	memcpy(exits, now->paths, sizeof(exits));
	priority = now->priority;
}
