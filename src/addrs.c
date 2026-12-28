// SPDX-License-Identifier: GPL-2.0-or-later
/* This host's addresses, in the table that the programs have of them: see
 * addrs.h.
 */
#define pr_fmt(...) "net: " __VA_ARGS__
#include <string.h>
#include <arpa/inet.h>
#include <linux/if_addr.h>
#include <linux/rtnetlink.h>
#include "address.h"
#include "addrs.h"
#include "map.h"
#include "nl.h"
#include "publish.h"
#include "lib/log.h"

static __u32 gen = 1;
static struct own_addr {
	struct ip ip;
	__u32 gen;
} own_addrs[ADDRS_MAX];
static unsigned int nown;

static void add(const struct ip *ip)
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

static void sweep(void)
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

void addrs_read(void (*each)(struct nlmsghdr *h))
{
	gen++;
	nl_dump(RTM_GETADDR, each);
	sweep();
}

bool addrs_note(struct nlmsghdr *h, struct ip *ip)
{
	void *address = NULL, *local = NULL, *broadcast = NULL;
	struct ifaddrmsg *m = NLMSG_DATA(h);
	int len = IFA_PAYLOAD(h);
	struct rtattr *a;

	*ip = (struct ip){};
	/* not this host's as long as another one may have it */
	if ((m->ifa_flags & (IFA_F_TENTATIVE | IFA_F_OPTIMISTIC)) ==
	    IFA_F_TENTATIVE)
		return false;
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
			add(ip);
		}
		memcpy(&ip->a[3], local, 4);
	} else if (m->ifa_family == AF_INET6) {
		memcpy(ip, local, sizeof(*ip));
	} else {
		return false;
	}
	add(ip);
	return true;
}
