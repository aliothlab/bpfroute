// SPDX-License-Identifier: GPL-2.0-or-later
/* Attachment of the programs to the interfaces, see ifaces.h. */
#define pr_fmt(...) "net: " __VA_ARGS__
#include <errno.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include "address.h"
#include "conf.h"
#include "ifaces.h"
#include "link.h"
#include "map.h"
#include "nl.h"
#include "publish.h"
#include "lib/log.h"

#define MAX_IFACES 256

/* Log a message about an interface, like netdev_info() in the kernel. */
#define iface_log(level, name, ...) \
	log_object(level, pr_fmt(""), name, __VA_ARGS__)

enum {
	WARNED_FAILED = 1,
	WARNED_UNFIT = 2,
	WARNED_UNKNOWN = 4,
	WARNED_FULL = 8
};

/* an interface that the programs are attached to */
struct iface {
	__u32 index;
	char name[IF_NAMESIZE];
	struct dev_addrs addrs;
};

/* warnings already logged about an interface that is not used */
struct told {
	__u32 index;
	unsigned int what;
};

static struct told told[MAX_IFACES];
static struct iface ifaces[MAX_IFACES];

static struct iface *find_iface(__u32 index)
{
	int i;

	for (i = 0; i < MAX_IFACES; i++)
		if (ifaces[i].index == index)
			return &ifaces[i];
	return NULL;
}

/* Whether this has not been logged since the interface appeared or was last
 * used.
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

/* Remove the map entries of an interface. The programs then ignore its packets,
 * even if they are still attached.
 */
static void forget_iface(struct iface *ifc)
{
	unpublish(bpf_map__fd(skel->maps.uplinks), &ifc->index);
	unpublish(bpf_map__fd(skel->maps.by_iif), &ifc->index);
	unpublish(bpf_map__fd(skel->maps.dev_addrs), &ifc->index);
	memset(ifc, 0, sizeof(*ifc));
}

/* Remove the links even if the interface was not used, as they belong to a
 * previous one with the same index.
 */
void ifaces_forget(__u32 index)
{
	struct iface *ifc = find_iface(index);

	if (ifc) {
		iface_log(LOG_INFO, ifc->name, "removed");
		forget_iface(ifc);
	}
	link_detach("uplink_egress_%u", index);
	drop_lan_links(index);
	clear_warned(index);
}

/* Link layer of an interface type: Ethernet, none, or unsupported. */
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

/* Whether the programs support the packet format of the interface. */
static bool usable(const struct net_link *l)
{
	__u8 how = framing(l->type);

	if (how != UPLINK_ETHER && conf_in_lan(conf, l->name) &&
	    warn_once(l->index, WARNED_UNFIT))
		iface_log(
			LOG_WARNING, l->name,
			"in lan but not an Ethernet device, not routing its traffic");
	if (!how && l->type != ARPHRD_LOOPBACK &&
	    warn_once(l->index, WARNED_UNKNOWN))
		iface_log(LOG_INFO, l->name,
			  "unsupported link type %u, ignoring", l->type);
	return how;
}

/* The field for an address, NULL for 169.254.0.0/16. */
static struct ip *kind_of(struct dev_addrs *addrs, const struct ip *ip)
{
	if (!is_v4(ip))
		return (ntohl(ip->a[0]) >> 22) == 0x3fa ? &addrs->link :
							  &addrs->v6;
	return (ntohl(ip->a[3]) >> 16) == 0xa9fe ? NULL : &addrs->v4;
}

/* Publish the first address of each kind. */
static bool publish_addrs(struct iface *ifc, const struct netstate *now,
			  bool added)
{
	struct dev_addrs is = {};
	const struct net_addr *a = now->addrs;
	struct ip *own;
	size_t i;

	for (i = 0; i < now->naddrs; i++, a++) {
		own = a->index == ifc->index ? kind_of(&is, &a->ip) : NULL;
		if (own && is_zero(own))
			*own = a->ip;
	}
	if (!added && !memcmp(&is, &ifc->addrs, sizeof(is)))
		return true;
	if (!map_publish(skel->maps.dev_addrs, &ifc->index, &is))
		return false;
	ifc->addrs = is;
	return true;
}

static bool attach_lan(const struct iface *ifc)
{
	__u64 bits = conf_ifname_bits(conf, ifc->name);
	__u32 index = ifc->index;

	return map_set(skel->maps.by_iif, &index, &bits) &&
	       link_attach(skel->progs.lan_ingress, AT_TCX, index,
			   "lan_ingress_%u", index) &&
	       link_attach(skel->progs.lan_egress, AT_TCX, index,
			   "lan_egress_%u", index);
}

/* Attach the programs to a new or renamed interface. */
static bool attach_iface(struct iface *ifc, const struct net_link *l)
{
	const __u32 how = framing(l->type), index = l->index;
	const bool lan = how == UPLINK_ETHER && conf_in_lan(conf, l->name);

	if (lan) {
		if (!attach_lan(ifc))
			return false;
	} else {
		unpublish(bpf_map__fd(skel->maps.by_iif), &index);
		drop_lan_links(index);
	}
	if (!link_attach(skel->progs.uplink_egress, AT_TCX, index,
			 "uplink_egress_%u", index) ||
	    !map_set(skel->maps.uplinks, &index, &how))
		return false;
	iface_log(LOG_INFO, l->name, "attached as %s",
		  lan		   ? "LAN interface" :
		  how == UPLINK_IP ? "layer 3 uplink" :
				     "uplink");
	return true;
}

/* Keep the entries of a renamed interface until they are updated, otherwise
 * packets of LAN hosts would pass unchecked.
 */
static bool use_link(const struct net_link *l, const struct netstate *now)
{
	struct iface *ifc = find_iface(l->index);
	const bool added = !ifc;
	int err;

	if (ifc && !strcmp(l->name, ifc->name))
		return publish_addrs(ifc, now, false);
	if (ifc)
		iface_log(LOG_INFO, l->name, "renamed from %s", ifc->name);
	if (!usable(l))
		return true;
	ifc = ifc ?: find_iface(0);
	if (!ifc) {
		if (warn_once(l->index, WARNED_FULL))
			iface_log(LOG_WARNING, l->name,
				  "more than %d interfaces, ignoring",
				  MAX_IFACES);
		return true;
	}
	ifc->index = l->index;
	memcpy(ifc->name, l->name, sizeof(ifc->name));
	if (publish_addrs(ifc, now, added) && attach_iface(ifc, l)) {
		clear_warned(l->index);
		return true;
	}
	err = errno;
	forget_iface(ifc);
	iface_log(warn_once(l->index, WARNED_FAILED) ? LOG_WARNING : LOG_DEBUG,
		  l->name, "failed to attach: %s, retrying every %d s",
		  strerror(err), NET_RETRY);
	return false;
}

bool ifaces_attach(const struct netstate *now)
{
	bool ok = true;
	size_t i;

	for (i = 0; i < MAX_IFACES; i++)
		if (ifaces[i].index && !netstate_link(now, ifaces[i].index))
			ifaces_forget(ifaces[i].index);
	for (i = 0; i < now->nlinks; i++)
		ok &= use_link(&now->links[i], now);
	return ok;
}

static void await_link(const struct netstate *now, const char *pattern)
{
	size_t i;

	for (i = 0; i < now->nlinks; i++)
		if (conf_ifname_matches(pattern, now->links[i].name))
			return;
	iface_log(LOG_INFO, pattern, "not present, waiting for it");
}

void ifaces_await(const struct netstate *now)
{
	size_t i;

	for (i = 0; i < conf->nlans; i++)
		await_link(now, conf->lans[i]);
	for (i = 0; i < OUT_MAX; i++)
		if (conf->outs[i].oifname[0])
			await_link(now, conf->outs[i].oifname);
}
