// SPDX-License-Identifier: GPL-2.0-or-later
/* IPv4 over a network of IPv6, as Android does it: the mutations of
 * packages/modules/Connectivity/bpf/progs/clatd.c, without the checks for what a
 * test does not send. run.py puts the numbers of the interfaces and the address
 * into the object in place of these.
 */
#include <linux/bpf.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define UPLINK 0x51510001
#define TUNNEL 0x51510002
/* the last two words of the address of this side, chosen so that no checksum
 * changes; the others are 2001:db8:64:0
 */
#define LOCAL2 0x51510003
#define LOCAL3 0x51510004
#define LOCAL4 0x040000c0 /* 192.0.0.4 */
#define PREFIX 0x64ff9b

SEC("tc/egress")
int egress4(struct __sk_buff *skb)
{
	struct ipv6hdr ip6 = { .version = 6 };
	struct iphdr ip4;

	if (skb->protocol != bpf_htons(ETH_P_IP) ||
	    bpf_skb_load_bytes(skb, 0, &ip4, sizeof(ip4)))
		return TC_ACT_PIPE;
	ip6.payload_len = bpf_htons(bpf_ntohs(ip4.tot_len) - 20);
	ip6.nexthdr = ip4.protocol;
	ip6.hop_limit = ip4.ttl;
	ip6.saddr.s6_addr32[0] = bpf_htonl(0x20010db8);
	ip6.saddr.s6_addr32[1] = bpf_htonl(0x00640000);
	ip6.saddr.s6_addr32[2] = LOCAL2;
	ip6.saddr.s6_addr32[3] = LOCAL3;
	ip6.daddr.s6_addr32[0] = bpf_htonl(PREFIX);
	ip6.daddr.s6_addr32[3] = ip4.daddr;
	if (bpf_skb_change_proto(skb, bpf_htons(ETH_P_IPV6), 0) ||
	    bpf_skb_store_bytes(skb, 0, &ip6, sizeof(ip6), 0))
		return TC_ACT_SHOT;
	return bpf_redirect(UPLINK, 0);
}

SEC("tc/ingress")
int ingress6(struct __sk_buff *skb)
{
	struct iphdr ip4 = { .version = 4, .ihl = 5 };
	struct ipv6hdr ip6;
	__u32 sum = 0, i;

	if (skb->protocol != bpf_htons(ETH_P_IPV6) ||
	    bpf_skb_load_bytes(skb, 0, &ip6, sizeof(ip6)) ||
	    ip6.saddr.s6_addr32[0] != bpf_htonl(PREFIX))
		return TC_ACT_PIPE;
	ip4.tot_len = bpf_htons(bpf_ntohs(ip6.payload_len) + 20);
	ip4.frag_off = bpf_htons(0x4000);
	ip4.ttl = ip6.hop_limit;
	ip4.protocol = ip6.nexthdr;
	ip4.saddr = ip6.saddr.s6_addr32[3];
	ip4.daddr = LOCAL4;
	for (i = 0; i < sizeof(ip4) / 2; i++)
		sum += ((__u16 *)&ip4)[i];
	sum = (sum & 0xffff) + (sum >> 16);
	ip4.check = ~((sum & 0xffff) + (sum >> 16));
	if (bpf_skb_change_proto(skb, bpf_htons(ETH_P_IP), 0) ||
	    bpf_skb_store_bytes(skb, 0, &ip4, sizeof(ip4), 0))
		return TC_ACT_SHOT;
	return bpf_redirect(TUNNEL, BPF_F_INGRESS);
}

char LICENSE[] SEC("license") = "GPL";
