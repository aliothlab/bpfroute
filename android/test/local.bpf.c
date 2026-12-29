// SPDX-License-Identifier: GPL-2.0-or-later
/* Who gets to the local network, as Android 17 has it: the function
 * should_block_local_network_packets() of
 * packages/modules/Connectivity/bpf/progs/ netd.c, without its cache and its
 * reports. world.py makes the tables, of the same keys, and puts them into the
 * object in place of these numbers.
 */
#include <stdbool.h>
#include <stddef.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

/* more than 32 bits, so that each takes an instruction with room for a table */
#define TABLE(n) ((void *)(0x151520000UL + (n)))
#define ACCESS TABLE(0) /* local_net_access_map */
#define ALLOWED TABLE(1) /* local_net_uid_host_allowlist_map */
#define PERMITTED \
	TABLE(2) /* PERMISSION_BIT_ACCESS_LOCAL_NETWORK, by the user number */

static __always_inline int passes(struct __sk_buff *skb, bool egress)
{
	struct {
		__u32 prefixlen, ifindex;
		struct in6_addr remote;
		__u16 proto;
		__be16 port;
	} to = { .prefixlen = 192, .ifindex = skb->ifindex };
	struct {
		__u32 prefixlen, uid, ifindex;
		struct in6_addr remote;
	} who = { .prefixlen = 192, .ifindex = skb->ifindex };
	__u32 uid = bpf_get_socket_uid(skb), l4 = sizeof(struct ipv6hdr);
	__u8 *yes, b = 0;

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		to.remote.s6_addr32[2] = bpf_htonl(0xffff);
		bpf_skb_load_bytes(skb,
				   egress ? offsetof(struct iphdr, daddr) :
					    offsetof(struct iphdr, saddr),
				   &to.remote.s6_addr32[3], 4);
		bpf_skb_load_bytes(skb, offsetof(struct iphdr, protocol), &b,
				   1);
		to.proto = b;
		bpf_skb_load_bytes(skb, 0, &b, 1);
		l4 = (b & 15) * 4;
	} else {
		bpf_skb_load_bytes(skb,
				   egress ? offsetof(struct ipv6hdr, daddr) :
					    offsetof(struct ipv6hdr, saddr),
				   &to.remote, sizeof(to.remote));
		bpf_skb_load_bytes(skb, offsetof(struct ipv6hdr, nexthdr), &b,
				   1);
		to.proto = b;
	}
	bpf_skb_load_bytes(skb, l4 + (egress ? 2 : 0), &to.port, 2);
	if (!uid || uid == 1000 || bpf_map_lookup_elem(PERMITTED, &uid))
		return 1;
	yes = bpf_map_lookup_elem(ACCESS, &to);
	if (!yes || *yes)
		return 1;
	who.uid = uid;
	who.remote = to.remote;
	yes = bpf_map_lookup_elem(ALLOWED, &who);
	return yes && *yes ? 1 : 0;
}

SEC("cgroup_skb/egress")
int egress(struct __sk_buff *skb)
{
	return passes(skb, true);
}

SEC("cgroup_skb/ingress")
int ingress(struct __sk_buff *skb)
{
	return passes(skb, false);
}

char LICENSE[] SEC("license") = "GPL";
