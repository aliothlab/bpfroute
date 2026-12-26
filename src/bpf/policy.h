/* SPDX-License-Identifier: GPL-2.0-only */
/* Conditions are bits of one word: a rule holds when every bit it needs is
 * set, and the first rule that holds decides.
 */
#ifndef BPF_POLICY_H
#define BPF_POLICY_H

#include "address.h"
#include "lru.h"
#include "maps.h"

/* loopback, multicast, broadcast, link-local, unspecified or this host's own */
static __always_inline bool stays_here(const struct ip *ip)
{
	__u32 top;

	if (is_v4(ip)) {
		top = bpf_ntohl(ip->a[3]);
		if (!top || top >> 24 == 127 || top >> 28 == 14 ||
		    top == 0xffffffff)
			return true;
	} else {
		top = bpf_ntohl(ip->a[0]);
		if (top >> 24 == 0xff || top >> 22 == 0x3fa || loopback(ip) ||
		    is_zero(ip))
			return true;
	}
	return bpf_map_lookup_elem(&local_addrs, ip);
}

/* the conditions on an address that hold for this one */
static __always_inline __u64 addr_bits(const struct ip *ip)
{
	struct lpm6 k6 = { 128, { ip->a[0], ip->a[1], ip->a[2], ip->a[3] } };
	struct lpm4 k4 = { 32, ip->a[3] };
	__u32 host = bpf_ntohl(ip->a[3]), index;
	struct page *page;
	__u64 *bits;
	__u8 class;

	if (!is_v4(ip)) {
		bits = bpf_map_lookup_elem(&nets6, &k6);
		return bits ? *bits : 0;
	}
	index = tops[host >> 16];
	page = bpf_map_lookup_elem(&pages, &index);
	if (!page)
		return 0;
	class = page->class[(host >> 8) & 0xff];
	if (class != CLASS_SPLIT)
		return class_bits[class];
	bits = bpf_map_lookup_elem(&nets4, &k4);
	return bits ? *bits : 0;
}

/* on its own, because guest_ingress() has no stack left for it */
static __noinline __u64 domains_sum(const void *key, __u32 nkey,
				    const void *copy, __u32 nvalue)
{
	return nh(&lru_key, key, nkey, copy, nvalue);
}

static __always_inline bool domains_of(void *map, const struct domain_key *key,
				       __u64 *bits)
{
	struct addr_domains domains;

	if (!lru_read(map, key, sizeof(*key), &domains, sizeof(domains),
		      offsetof(struct addr_domains, csum), domains_sum))
		return false;
	*bits = domains.bits;
	return true;
}

/* The conditions on the domain that this address was last answered for to who
 * connects now. A cgroup that never asked may have had another ask for it, so
 * the last answer to anybody of this host counts.
 */
static __always_inline __u64 domain_bits(const struct ip *ip, __u64 who,
					 bool lan)
{
	struct domain_key key = { .ip = *ip, .who = who };
	__u64 bits = 0;

	if (lan) {
		domains_of(&lan_domains, &key, &bits);
	} else if (!domains_of(&host_domains, &key, &bits)) {
		key.who = 0;
		domains_of(&host_domains, &key, &bits);
	}
	return bits;
}

static __always_inline __u64 dst_bits(const struct ip *ip, __be16 dport,
				      __u8 proto, __u64 who, bool lan)
{
	__u64 bits = addr_bits(ip) & cfg.daddr_mask, *more;
	__u16 port = bpf_ntohs(dport);

	more = bpf_map_lookup_elem(&by_port, &port);
	if (more)
		bits |= *more;
	bits |= domain_bits(ip, who, lan);
	return bits | (proto == IPPROTO_TCP ? cfg.tcp_bits : cfg.udp_bits);
}

/* The first rule of route whose conditions all hold. */
static __noinline __u32 rule_of(__u64 truth)
{
	__u32 i;

	for (i = 0; i < RULE_MAX; i++) {
		if (i >= cfg.nroutes)
			break;
		if ((truth & routes[i].need) == routes[i].need)
			return i;
	}
	return RULE_MAX;
}

static __always_inline __u8 out_of(__u32 rule)
{
	return rule < RULE_MAX ? routes[rule].out : OUT_REJECT;
}

static __always_inline __u8 route_of(__u64 truth)
{
	return out_of(rule_of(truth));
}

/* an outbound of type tproxy */
static __always_inline struct outbound *proxy(__u8 out)
{
	__u32 i = out;
	struct outbound *o;

	if (out >= OUT_MAX)
		return NULL;
	o = bpf_map_lookup_elem(&outbounds, &i);
	return o && o->port ? o : NULL;
}

/* What was noted while its outbound was another one means nothing now. */
static __always_inline bool current(__u8 out, __u32 gen)
{
	__u32 i = out;
	struct outbound *o;

	if (out >= OUT_MAX)
		return true;
	o = bpf_map_lookup_elem(&outbounds, &i);
	return o && o->gen == gen;
}

static __always_inline __u32 gen_of(__u8 out)
{
	__u32 i = out;
	struct outbound *o;

	o = out < OUT_MAX ? bpf_map_lookup_elem(&outbounds, &i) : NULL;
	return o ? o->gen : 0;
}

static __always_inline bool is_proxy(__u32 uid)
{
	return bpf_map_lookup_elem(&proxy_uids, &uid);
}

static __always_inline __u64 identity_bits(struct sock_info *info)
{
	__u64 bits = 0, *more;

	more = bpf_map_lookup_elem(&by_uid, &info->uid);
	if (more)
		bits |= *more;
	more = bpf_map_lookup_elem(&by_gid, &info->gid);
	if (more)
		bits |= *more;
	if (info->proc[0]) {
		more = bpf_map_lookup_elem(&by_proc, info->proc);
		if (more)
			bits |= *more;
	}
	more = bpf_map_lookup_elem(&by_cgroup, &info->cgroup);
	if (more)
		bits |= *more;
	return bits;
}

#endif
