/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Reading the headers of a packet. */
#ifndef BPF_PACKET_H
#define BPF_PACKET_H

#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include "kernel.h"
#include "abi.h"
#include "address.h"

#define NEXTHDR_HOP 0
#define NEXTHDR_ROUTING 43
#define NEXTHDR_FRAGMENT 44
#define NEXTHDR_AUTH 51
#define NEXTHDR_DEST 60
#define EXTHDRS_MAX 8

#define ICMP_HLEN 8
#define ICMP_DEST_UNREACH 3
#define ICMP_TIME_EXCEEDED 11
#define ICMP_PARAMETERPROB 12
#define ICMPV6_INFOMSG_MASK 0x80

#define TCP_SEQ 4
#define TCP_FLAGS 13
#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_ACK 0x10

#define STUN_HEADER 20
#define STUN_COOKIE 0x2112a442
#define STUN_NOT_TYPE 0xc000

/* PKT_OTHER: not TCP or UDP. PKT_BAD: what it carries cannot be told. */
enum { PKT_OTHER, PKT_BAD, PKT_WHOLE, PKT_FIRST, PKT_REST };

struct pkt {
	struct flow_key key;
	__u32 frag_id;
	__u32 l3;
	__u32 l4;
	__u8 frag_proto;
	__u8 v6;
};

static __always_inline __be16 skb_protocol(const struct __sk_buff *skb)
{
	return (__force __be16)skb->protocol;
}

/* RFC 8200 4: the headers between the IPv6 header and what it carries. */
static __always_inline int skip_exthdrs(struct __sk_buff *skb, struct pkt *p)
{
	struct {
		__u8 nexthdr;
		__u8 len;
		__be16 off;
		__be32 id;
	} h;
	__u32 size, i;
	int kind = PKT_WHOLE;

	for (i = 0; i < EXTHDRS_MAX; i++) {
		switch (p->key.proto) {
		case NEXTHDR_HOP:
		case NEXTHDR_ROUTING:
		case NEXTHDR_DEST:
		case NEXTHDR_AUTH:
		case NEXTHDR_FRAGMENT:
			break;
		default:
			return kind;
		}
		if (bpf_skb_load_bytes(skb, p->l4, &h, sizeof(h)))
			return PKT_BAD;
		size = (h.len + 1) * 8;
		if (p->key.proto == NEXTHDR_AUTH) {
			size = (h.len + 2) * 4;
		} else if (p->key.proto == NEXTHDR_FRAGMENT) {
			size = sizeof(h);
			p->frag_id = (__force __u32)h.id;
			p->frag_proto = h.nexthdr;
			if (h.off & bpf_htons(0xfff8))
				return PKT_REST;
			if (h.off & bpf_htons(1))
				kind = PKT_FIRST;
		}
		p->key.proto = h.nexthdr;
		p->l4 += size;
	}
	return PKT_BAD;
}

/* Addresses and ports of a TCP or UDP packet whose IP header starts at l3. */
__weak __noinline int parse(struct __sk_buff *skb, __u32 l3,
			    struct pkt *p __arg_nonnull)
{
	int kind = PKT_WHOLE;
	struct ipv6hdr ip6;
	__be16 ports[2];
	struct iphdr ip;

	__builtin_memset(p, 0, sizeof(*p));
	p->l3 = l3;
	if (skb_protocol(skb) == bpf_htons(ETH_P_IP)) {
		if (bpf_skb_load_bytes(skb, l3, &ip, sizeof(ip)) || ip.ihl < 5)
			return PKT_BAD;
		map4(&p->key.saddr, ip.saddr);
		map4(&p->key.daddr, ip.daddr);
		p->key.proto = ip.protocol;
		p->l4 = l3 + ip.ihl * 4;
		p->frag_id = (__force __u16)ip.id;
		p->frag_proto = ip.protocol;
		if (ip.frag_off & bpf_htons(0x1fff))
			kind = PKT_REST;
		else if (ip.frag_off & bpf_htons(0x2000))
			kind = PKT_FIRST;
	} else if (skb_protocol(skb) == bpf_htons(ETH_P_IPV6)) {
		if (bpf_skb_load_bytes(skb, l3, &ip6, sizeof(ip6)))
			return PKT_BAD;
		p->v6 = 1;
		__builtin_memcpy(&p->key.saddr, &ip6.saddr, 16);
		__builtin_memcpy(&p->key.daddr, &ip6.daddr, 16);
		p->key.proto = ip6.nexthdr;
		p->l4 = l3 + sizeof(ip6);
		kind = skip_exthdrs(skb, p);
		if (kind == PKT_BAD)
			return kind;
	} else {
		return PKT_OTHER;
	}
	/* behind the fragment header another extension header may come */
	if (p->v6 && kind == PKT_REST)
		return kind;
	if (p->key.proto != IPPROTO_TCP && p->key.proto != IPPROTO_UDP)
		return PKT_OTHER;
	if (kind == PKT_REST)
		return kind;
	if (bpf_skb_load_bytes(skb, p->l4, ports, sizeof(ports)))
		return PKT_BAD;
	p->key.sport = ports[0];
	p->key.dport = ports[1];
	return kind;
}

/* Whether a STUN message is all that the datagram holds: RFC 8489 5 and 6.3. Of
 * several datagrams in one packet the first counts, of one in fragments the
 * length in the first is that of the whole.
 */
static __always_inline bool is_stun(struct __sk_buff *skb, const struct pkt *p)
{
	struct {
		struct udphdr udp;
		__be16 type;
		__be16 len;
		__be32 cookie;
	} h;
	__u32 size = skb->gso_size;

	if (bpf_skb_load_bytes(skb, p->l4, &h, sizeof(h)))
		return false;
	if (!size)
		size = bpf_ntohs(h.udp.len) - sizeof(h.udp);
	return h.cookie == bpf_htonl(STUN_COOKIE) &&
	       !(h.type & bpf_htons(STUN_NOT_TYPE)) &&
	       !(h.len & bpf_htons(3)) &&
	       size == STUN_HEADER + bpf_ntohs(h.len);
}

/* Whether this is an ICMP error; quoted: the packet it is about, as far as that
 * can be told.
 */
static __always_inline bool icmp_error(struct __sk_buff *skb,
				       const struct pkt *p, struct pkt *quoted)
{
	__u8 type;

	if (p->key.proto != (p->v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP) ||
	    bpf_skb_load_bytes(skb, p->l4, &type, 1))
		return false;
	if (p->v6 ? type & ICMPV6_INFOMSG_MASK :
		    type != ICMP_DEST_UNREACH && type != ICMP_TIME_EXCEEDED &&
			    type != ICMP_PARAMETERPROB)
		return false;
	parse(skb, p->l4 + ICMP_HLEN, quoted);
	return true;
}

static __always_inline __u8 tcp_flags(struct __sk_buff *skb,
				      const struct pkt *p)
{
	__u8 flags;

	if (p->key.proto != IPPROTO_TCP ||
	    bpf_skb_load_bytes(skb, p->l4 + TCP_FLAGS, &flags, 1))
		return 0;
	return flags;
}

static __always_inline bool opens_connection(struct __sk_buff *skb,
					     const struct pkt *p)
{
	return (tcp_flags(skb, p) & (TCP_SYN | TCP_ACK)) == TCP_SYN;
}

static __always_inline __u32 tcp_seq(struct __sk_buff *skb, const struct pkt *p)
{
	__be32 seq = 0;

	bpf_skb_load_bytes(skb, p->l4 + TCP_SEQ, &seq, sizeof(seq));
	return bpf_ntohl(seq);
}

#endif
