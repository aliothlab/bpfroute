/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Rule matching. Each condition is one bit. A rule matches when all of its bits
 * are set, and the first matching rule decides.
 */
#ifndef BPF_POLICY_H
#define BPF_POLICY_H

#include "kernel.h"
#include "abi.h"
#include "address.h"
#include "config.h"
#include "maps.h"
#include "publish.h"

static __always_inline bool link_local(const struct ip *ip)
{
	return bpf_ntohl(ip->a[0]) >> 22 == 0x3fa;
}

/* loopback, multicast, broadcast, link-local, unspecified or local address */
static __always_inline bool addr_is_local(const struct ip *ip)
{
	__u32 top;

	if (is_v4(ip)) {
		top = bpf_ntohl(ip->a[3]);
		if (!top || top >> 24 == 127 || top >> 28 == 14 ||
		    top == 0xffffffff)
			return true;
	} else {
		top = bpf_ntohl(ip->a[0]);
		if (top >> 24 == 0xff || link_local(ip) || loopback(ip) ||
		    is_zero(ip))
			return true;
	}
	return bpf_map_lookup_elem(&local_addrs, ip);
}

/* matching conditions on the address */
static __noinline __maybe_unused __u64 addr_bits(const struct ip *ip)
{
	struct lpm6 k6 = { 128, { ip->a[0], ip->a[1], ip->a[2], ip->a[3] } };
	struct lpm4 k4 = { 32, ip->a[3] };
	__u32 host = bpf_ntohl(ip->a[3]), index;
	struct lpm4_page *page;
	__u64 *bits;
	__u8 class;

	if (!is_v4(ip)) {
		bits = bpf_map_lookup_elem(&lpm6, &k6);
		return bits ? *bits : 0;
	}
	index = lpm4_top[host >> 16];
	page = bpf_map_lookup_elem(&lpm4_pages, &index);
	if (!page)
		return 0;
	class = page->class[(host >> 8) & 0xff];
	if (class != CLASS_SPLIT)
		return class_bits[class];
	bits = bpf_map_lookup_elem(&lpm4, &k4);
	return bits ? *bits : 0;
}

static __always_inline bool known_bits(const struct domain_key *key,
				       __u64 *bits)
{
	__u32 zero = 0, *flushed = bpf_map_lookup_elem(&flushes, &zero);
	struct known_domain known;

	if (!published(&domains, key, &known) || !flushed ||
	    *flushed != known.flushed)
		return false;
	*bits = known.bits;
	return true;
}

/* Matching domain conditions for an address and client. A program may consist
 * of several processes that resolve names for each other, so if the process has
 * not resolved the address itself, the records of its program are used. program
 * is NULL for LAN hosts.
 */
static __noinline __maybe_unused __u64
domain_bits(const struct ip *ip, __u64 who, const struct program *program)
{
	struct domain_key key = {
		.kind = program ? ASKED_BY_PROCESS : ASKED_BY_LAN,
		.who = who,
	};
	__u64 bits = 0, *number;

	if (!ip)
		return 0;
	key.ip = *ip;
	if ((who || !program) && known_bits(&key, &bits))
		return bits;
	if (!program || !program->proc[0])
		return 0;
	number = bpf_map_lookup_elem(&programs, program);
	if (!number)
		return 0;
	key.kind = ASKED_BY_PROGRAM;
	key.who = *number;
	return known_bits(&key, &bits) ? bits : 0;
}

/* matching conditions on the destination, except domains */
static __always_inline __u64 to_bits(const struct ip *ip, __be16 dport,
				     __u8 proto)
{
	__u64 bits = addr_bits(ip) & cfg.daddr_mask, *more;
	__u16 port = bpf_ntohs(dport);

	more = bpf_map_lookup_elem(&by_port, &port);
	if (more)
		bits |= *more;
	return bits | (proto == IPPROTO_TCP ? cfg.tcp_bits : cfg.udp_bits);
}

static __always_inline __u64 dst_bits(const struct ip *ip, __be16 dport,
				      __u8 proto, __u64 who,
				      const struct program *program)
{
	return to_bits(ip, dport, proto) | domain_bits(ip, who, program);
}

/* First matching rule of route. A global function, so that the verifier checks
 * it only once.
 */
__weak __noinline __u32 rule_of(__u64 matched)
{
	__u32 i;

	for (i = 0; i < RULE_MAX; i++) {
		if (i >= cfg.nroutes)
			break;
		if ((matched & routes[i].match) == routes[i].match)
			return i;
	}
	return RULE_MAX;
}

/* Whether the first matching rule of the dns section is hijack. */
__weak __noinline bool hijacks(__u64 matched)
{
	__u32 i;

	for (i = 0; i < RULE_MAX; i++) {
		if (i >= cfg.ndns)
			break;
		if ((matched & dns_rules[i].match) == dns_rules[i].match)
			return dns_rules[i].out == DNS_HIJACK;
	}
	return false;
}

static __always_inline __u8 out_of(__u32 rule)
{
	return rule < RULE_MAX ? routes[rule].out : OUT_REJECT;
}

static __always_inline __u8 route_of(__u64 matched)
{
	return out_of(rule_of(matched));
}

/* outbound of type tproxy */
static __always_inline struct outbound *proxy(__u8 out)
{
	__u32 i = out;
	struct outbound *o;

	if (out >= OUT_MAX)
		return NULL;
	o = bpf_map_lookup_elem(&outbounds, &i);
	return o && o->port ? o : NULL;
}

/* whether flows of an outbound end at a socket of this host */
static __always_inline bool ends_here(__u8 out)
{
	return out == OUT_RELAY || proxy(out);
}

/* whether the proxy of an outbound accepts TCP connections */
static __always_inline bool listening(__u8 out)
{
	__u32 idx = out * 2;
	struct bpf_sock *sk = bpf_map_lookup_elem(&proxy_socks, &idx);

	if (!sk)
		return false;
	bpf_sk_release(sk);
	return true;
}

/* Entries recorded for a previous outbound in the same slot are invalid, and for
 * the relay those of another configuration.
 */
static __always_inline bool flow_valid(__u8 out, __u32 gen)
{
	__u32 i = out;
	struct outbound *o;

	if (out == OUT_RELAY)
		return gen == cfg.id;
	if (out >= OUT_MAX)
		return true;
	o = bpf_map_lookup_elem(&outbounds, &i);
	return o && o->gen == gen;
}

static __always_inline __u32 gen_of(__u8 out)
{
	__u32 i = out;
	struct outbound *o;

	if (out == OUT_RELAY)
		return cfg.id;
	o = out < OUT_MAX ? bpf_map_lookup_elem(&outbounds, &i) : NULL;
	return o ? o->gen : 0;
}

static __always_inline bool is_proxy(__u32 uid)
{
	return bpf_map_lookup_elem(&proxy_uids, &uid);
}

/* matching conditions on a device connected through an inbound */
static __always_inline __u64 device_bits(const struct origin *origin)
{
	struct mac mac = {};
	__u64 bits = 0, *more;
	struct ip from;

	more = bpf_map_lookup_elem(&by_inbound, origin->inbound);
	if (more)
		bits |= *more;
	__builtin_memcpy(mac.a, origin->mac, sizeof(mac.a));
	more = bpf_map_lookup_elem(&by_mac, &mac);
	if (more)
		bits |= *more;
	__builtin_memcpy(&from, origin->addr, sizeof(from));
	if (cfg.saddr_mask)
		bits |= addr_bits(&from) & cfg.saddr_mask;
	return bits;
}

static __noinline __maybe_unused __u64 identity_bits(struct sock_info *info)
{
	__u64 bits = 0, *more;

	if (info->device)
		return device_bits(&info->origin);
	more = bpf_map_lookup_elem(&by_uid, &info->uid);
	if (more)
		bits |= *more;
	more = bpf_map_lookup_elem(&by_gid, &info->gid);
	if (more)
		bits |= *more;
	if (info->program.proc[0]) {
		more = bpf_map_lookup_elem(&by_proc, info->program.proc);
		if (more)
			bits |= *more;
	}
	more = bpf_map_lookup_elem(&by_cgroup, &info->program.cgroup);
	if (more)
		bits |= *more;
	return bits;
}

#endif
