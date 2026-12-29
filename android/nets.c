// SPDX-License-Identifier: GPL-2.0-or-later
/* Which networks there are, which one is the default, and which the system
 * keeps for itself, as that for calls. netd says it by its rules,
 * RouteController.cpp: each network has one for the sockets that have chosen
 * it, and the default one has another for all others.
 */
#define pr_fmt(...) "networks: " __VA_ARGS__
#include <stdbool.h>
#include <string.h>
#include <linux/fib_rules.h>
#include <linux/rtnetlink.h>
#include "map.h"
#include "nets.h"
#include "nl.h"
#include "publish.h"
#include "bpf/android.h"
#include "lib/log.h"

struct network {
	__u32 netid;
	__u32 table;
	__u32 kind;
};

struct entry {
	__u32 key;
	__u32 kind;
};

static struct {
	struct network nets[NETS_MAX / 2];
	size_t nnets;
	__u32 defaults[8];
	size_t ndefaults;
} found;

static struct {
	struct entry e[NETS_MAX];
	size_t n;
} known;

static __u32 number(const struct rtattr *a)
{
	__u32 n;

	memcpy(&n, RTA_DATA(a), sizeof(n));
	return n;
}

static void on_rule(struct nlmsghdr *h)
{
	struct fib_rule_hdr *r = NLMSG_DATA(h);
	int len = h->nlmsg_len - NLMSG_LENGTH(sizeof(*r));
	struct rtattr *a = (void *)((char *)r + NLMSG_ALIGN(sizeof(*r)));
	__u32 priority = 0, mark = 0, table = r->table;

	if (h->nlmsg_type != RTM_NEWRULE)
		return;
	for (; RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type == FRA_PRIORITY)
			priority = number(a);
		else if (a->rta_type == FRA_FWMARK)
			mark = number(a);
		else if (a->rta_type == FRA_TABLE)
			table = number(a);
	}
	if (priority == PRIORITY_DEFAULT &&
	    found.ndefaults < sizeof(found.defaults) / sizeof(__u32))
		found.defaults[found.ndefaults++] = table;
	if (priority != PRIORITY_CHOSEN || !(mark & MARK_CHOSEN))
		return;
	if (found.nnets == ARRAY_SIZE(found.nets)) {
		pr_ratelimited(LOG_WARNING, "more than %zu, ignoring the rest",
			       found.nnets);
		return;
	}
	found.nets[found.nnets++] = (struct network){
		.netid = mark & MARK_NETWORK,
		.table = table,
		.kind = (mark & MARK_SYSTEM) == MARK_SYSTEM ? NET_SYSTEM :
							      NET_OTHER,
	};
}

/* A network may have several interfaces, all of which are the default ones
 * then.
 */
static void find_defaults(void)
{
	struct network *n, *m;
	size_t i;

	for (n = found.nets; n < found.nets + found.nnets; n++)
		for (i = 0; i < found.ndefaults; i++)
			if (n->table == found.defaults[i])
				for (m = found.nets;
				     m < found.nets + found.nnets; m++)
					if (m->netid == n->netid)
						m->kind = NET_DEFAULT;
}

static struct entry *find(struct entry *e, size_t n, __u32 key)
{
	for (; n; e++, n--)
		if (e->key == key)
			return e;
	return NULL;
}

void nets_read(void)
{
	struct entry now[NETS_MAX], *e;
	size_t n = 0, i;
	__u32 key;
	int of;

	memset(&found, 0, sizeof(found));
	nl_dump(RTM_GETRULE, on_rule);
	find_defaults();
	for (i = 0; i < found.nnets; i++) {
		for (of = 0; of < 2; of++) {
			/* both families have the same rules */
			key = of ? found.nets[i].table - NETD_TABLES :
				   NET_OF(found.nets[i].netid);
			if ((of && found.nets[i].table <= NETD_TABLES) ||
			    find(now, n, key))
				continue;
			now[n++] = (struct entry){ key, found.nets[i].kind };
		}
	}
	for (i = 0; i < n; i++) {
		e = find(known.e, known.n, now[i].key);
		if (!e || e->kind != now[i].kind)
			map_set(skel->maps.nets, &now[i].key, &now[i].kind);
	}
	for (i = 0; i < known.n; i++)
		if (!find(now, n, known.e[i].key))
			unpublish(bpf_map__fd(skel->maps.nets),
				  &known.e[i].key);
	memcpy(known.e, now, n * sizeof(*now));
	known.n = n;
}
