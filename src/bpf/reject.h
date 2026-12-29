/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What a LAN host is told of a packet that goes nowhere. The packet itself is
 * made into the answer and leaves by the interface it came in on.
 */
#ifndef BPF_REJECT_H
#define BPF_REJECT_H

#include <linux/if_packet.h>
#include "kernel.h"
#include "abi.h"
#include "address.h"
#include "maps.h"
#include "packet.h"
#include "publish.h"

#define IP_DF 0x4000
#define TTL 64
#define ICMP_PORT_UNREACH 3
#define ICMPV6_DEST_UNREACH 1
#define ICMPV6_PORT_UNREACH 4
/* RFC 1812 4.3.2.3 and RFC 4443 3.1: how much of a packet an error quotes */
#define QUOTE4 (576 - sizeof(struct iphdr) - sizeof(struct icmp))
#define QUOTE6 (1280 - sizeof(struct ipv6hdr) - sizeof(struct icmp))

struct icmp {
	__u8 type;
	__u8 code;
	__sum16 sum;
	__be32 unused;
};

/* taken: whether an answer is being written here */
struct answer {
	__u32 taken;
	__u8 b[sizeof(struct ipv6hdr) + sizeof(struct icmp) + QUOTE6 + 4];
};

struct pseudo {
	struct ip saddr;
	struct ip daddr;
	__be32 len;
	__be32 proto;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct answer);
} answer SEC(".maps");

static __always_inline __u16 fold(__u64 sum)
{
	sum = (sum & 0xffff) + (sum >> 16);
	return (sum & 0xffff) + (sum >> 16);
}

/* An IPv4 address is kept behind ::ffff, which adds nothing to a sum. */
static __always_inline __s64 pseudo_sum(const struct ip *saddr,
					const struct ip *daddr, __u8 proto,
					__u32 len)
{
	struct pseudo ph = {
		.saddr = *saddr,
		.daddr = *daddr,
		.len = bpf_htonl(len),
		.proto = bpf_htonl(proto),
	};

	return bpf_csum_diff(NULL, 0, (void *)&ph, sizeof(ph), 0);
}

/* Writes the IP header of an answer to p with len bytes behind it; its length. */
static __always_inline int ip_header(void *h, const struct pkt *p,
				     const struct ip *saddr, __u8 proto,
				     __u16 len)
{
	const struct ip *daddr = &p->key.saddr;
	struct ipv6hdr *ip6 = h;
	struct iphdr *ip = h;
	__s64 sum;

	if (p->v6) {
		__builtin_memset(ip6, 0, sizeof(*ip6));
		ip6->version = 6;
		ip6->payload_len = bpf_htons(len);
		ip6->nexthdr = proto;
		ip6->hop_limit = TTL;
		__builtin_memcpy(&ip6->saddr, saddr, sizeof(*saddr));
		__builtin_memcpy(&ip6->daddr, daddr, sizeof(*daddr));
		return sizeof(*ip6);
	}
	__builtin_memset(ip, 0, sizeof(*ip));
	ip->version = 4;
	ip->ihl = 5;
	ip->tot_len = bpf_htons(sizeof(*ip) + len);
	ip->frag_off = bpf_htons(IP_DF);
	ip->ttl = TTL;
	ip->protocol = proto;
	ip->saddr = saddr->a[3];
	ip->daddr = daddr->a[3];
	sum = bpf_csum_diff(NULL, 0, h, sizeof(*ip), 0);
	if (sum < 0)
		return -1;
	ip->check = (__force __sum16)~fold(sum);
	return sizeof(*ip);
}

static __always_inline int send_back(struct __sk_buff *skb,
				     const struct mac *mac)
{
	__u8 eth[2 * ETH_ALEN];

	if (bpf_skb_load_bytes(skb, 0, eth + ETH_ALEN, ETH_ALEN))
		return TCX_DROP;
	__builtin_memcpy(eth, mac->a, ETH_ALEN);
	if (bpf_skb_store_bytes(skb, 0, eth, sizeof(eth), 0))
		return TCX_DROP;
	return bpf_redirect(skb->ifindex, 0);
}

/* The header that answers a segment with so many bytes of data. */
static __always_inline void reset_header(struct tcphdr *rst,
					 const struct tcphdr *th, __u32 data)
{
	rst->source = th->dest;
	rst->dest = th->source;
	rst->doff = sizeof(*rst) / 4;
	rst->rst = 1;
	if (th->ack) {
		rst->seq = th->ack_seq;
	} else {
		rst->ack = 1;
		rst->ack_seq = bpf_htonl(bpf_ntohl(th->seq) + data + th->syn +
					 th->fin);
	}
}

/* RFC 9293 3.10.7.1: the reset a segment gets that belongs to no connection.
 * The segment itself becomes the answer.
 */
static __always_inline int reset(struct __sk_buff *skb, const struct pkt *p,
				 const struct mac *mac)
{
	union {
		struct iphdr v4;
		struct ipv6hdr v6;
	} ip = {};
	__u32 check = p->l4 + offsetof(struct tcphdr, check);
	struct tcphdr th, rst = {};
	__u32 total, headers;
	__s64 ph, sum;
	__be16 len;
	int hl;

	if (bpf_skb_load_bytes(skb, p->l4, &th, sizeof(th)) || th.rst ||
	    bpf_skb_load_bytes(skb, p->l3 + (p->v6 ? 4 : 2), &len, sizeof(len)))
		return TCX_DROP;
	total = bpf_ntohs(len);
	headers = (p->v6 ? 0 : sizeof(ip.v4)) + th.doff * 4;
	if (th.doff < 5 || total < headers ||
	    p->l3 + (p->v6 ? sizeof(ip.v6) : 0) + total > skb->len)
		return TCX_DROP;

	reset_header(&rst, &th, total - headers);
	ph = pseudo_sum(&p->key.daddr, &p->key.saddr, IPPROTO_TCP, sizeof(rst));
	sum = bpf_csum_diff(NULL, 0, (void *)&rst, sizeof(rst), 0);
	hl = ip_header(&ip, p, &p->key.daddr, IPPROTO_TCP, sizeof(rst));
	if (ph < 0 || sum < 0 || hl < 0)
		return TCX_DROP;
	rst.check = (__force __sum16)fold(ph);

	/* A sum the device made of the bytes that came goes when the length
	 * changes. A checksum the sender left to the device stays left to it:
	 * the field then holds the sum of the pseudo-header, and the last
	 * call, which turns that into the whole checksum, changes nothing.
	 */
	if (bpf_skb_change_tail(skb, p->l4 + sizeof(rst) + 4, 0) ||
	    bpf_skb_change_tail(skb, p->l4 + sizeof(rst), 0) ||
	    bpf_skb_store_bytes(skb, p->l3, &ip, hl, 0) ||
	    bpf_skb_store_bytes(skb, p->l4, &rst, sizeof(rst), 0) ||
	    bpf_l4_csum_replace(skb, check, 0, fold(sum) + 2 * fold(ph), 0))
		return TCX_DROP;
	return send_back(skb, mac);
}

/* The ICMP header in front of a quote of so many bytes, and its checksum. */
static __always_inline bool unreachable_header(struct icmp *icmp,
					       const struct pkt *p,
					       const struct ip *own,
					       __u32 quote)
{
	__s64 sum = 0;

	icmp->type = p->v6 ? ICMPV6_DEST_UNREACH : ICMP_DEST_UNREACH;
	icmp->code = p->v6 ? ICMPV6_PORT_UNREACH : ICMP_PORT_UNREACH;
	icmp->sum = 0;
	icmp->unused = 0;
	if (p->v6)
		sum = pseudo_sum(own, &p->key.saddr, IPPROTO_ICMPV6,
				 sizeof(*icmp) + quote);
	if (sum >= 0)
		sum = bpf_csum_diff(NULL, 0, (void *)icmp,
				    (sizeof(*icmp) + quote + 3) & ~3u,
				    (__force __wsum)fold(sum));
	if (sum < 0)
		return false;
	icmp->sum = (__force __sum16)~fold(sum);
	return true;
}

/* Port unreachable, from this host's address on the interface. The packet is
 * first cut down to its IP header: that drops a checksum left to the device,
 * which would otherwise be written into the quote later.
 */
static __always_inline int write_unreachable(struct __sk_buff *skb,
					     const struct pkt *p,
					     const struct mac *mac,
					     struct answer *a)
{
	__u32 ifindex = skb->ifindex, head, quote, whole;
	struct dev_addrs dev;
	const struct ip *own;
	struct icmp *icmp;
	__be16 len;

	if (!published(&dev_addrs, &ifindex, &dev))
		return TCX_DROP;
	own = p->v6 ? &dev.v6 : &dev.v4;
	if (is_zero(own) ||
	    bpf_skb_load_bytes(skb, p->l3 + (p->v6 ? 4 : 2), &len, sizeof(len)))
		return TCX_DROP;
	whole = bpf_ntohs(len) + (p->v6 ? sizeof(struct ipv6hdr) : 0);
	if (whole < p->l4 - p->l3 + 8 || p->l3 + whole > skb->len)
		return TCX_DROP;
	quote = p->v6 ? QUOTE6 : QUOTE4;
	if (whole < quote)
		quote = whole;
	if (quote < sizeof(struct iphdr) + 8 || quote > QUOTE6)
		return TCX_DROP;
	head = (p->v6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr)) +
	       sizeof(*icmp);
	icmp = (void *)a->b + head - sizeof(*icmp);

	if (bpf_skb_load_bytes(skb, p->l3, a->b + head, quote) ||
	    bpf_skb_change_tail(skb, p->l4, 0) ||
	    bpf_skb_change_tail(skb, ETH_HLEN + head + quote, 0) ||
	    ip_header(a->b, p, own, p->v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP,
		      sizeof(*icmp) + quote) < 0)
		return TCX_DROP;
	__builtin_memset(a->b + head + quote, 0, 4);
	if (!unreachable_header(icmp, p, own, quote) ||
	    bpf_skb_store_bytes(skb, ETH_HLEN, a->b, head + quote, 0))
		return TCX_DROP;
	return send_back(skb, mac);
}

/* With PREEMPT_RT the packet of another host may come in between on the same
 * CPU. It must not get into this answer; it goes unanswered, like those that
 * come faster than they are answered.
 */
static __always_inline int port_unreachable(struct __sk_buff *skb,
					    const struct pkt *p,
					    const struct mac *mac)
{
	__u32 zero = 0;
	struct answer *a = bpf_map_lookup_elem(&answer, &zero);
	int verdict;

	if (!a || __sync_lock_test_and_set(&a->taken, 1))
		return TCX_DROP;
	verdict = write_unreachable(skb, p, mac, a);
	__sync_lock_test_and_set(&a->taken, 0);
	return verdict;
}

static __always_inline bool one_host(const struct ip *ip)
{
	__u32 top;

	if (is_v4(ip)) {
		top = bpf_ntohl(ip->a[3]) >> 24;
		return top && top != 127 && top < 224;
	}
	if (!ip->a[0] && !ip->a[1] && !ip->a[2])
		return bpf_ntohl(ip->a[3]) > 1;
	return bpf_ntohl(ip->a[0]) >> 24 != 0xff;
}

/* The sender is told that its packet goes nowhere: a reset for a TCP segment,
 * port unreachable for anything else. RFC 1122 3.2.2 and RFC 4443 2.4: no
 * answer to what was not sent by one host to one host.
 */
__noinline int reject(struct __sk_buff *skb, const struct pkt *p __arg_nonnull,
		      int kind, const struct mac *mac __arg_nonnull)
{
	__u32 plain = p->v6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr);

	if (skb->pkt_type != PACKET_HOST || !one_host(&p->key.saddr) ||
	    !one_host(&p->key.daddr))
		return TCX_DROP;
	if (p->key.proto == IPPROTO_TCP && kind == PKT_WHOLE &&
	    p->l4 - p->l3 == plain)
		return reset(skb, p, mac);
	return port_unreachable(skb, p, mac);
}

#endif
