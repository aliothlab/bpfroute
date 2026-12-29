// SPDX-License-Identifier: GPL-2.0-or-later
#include "kernel.h"
#include "abi.h"
#include "packet.h"

#define DHCP_CLIENT 68
#define DHCP_SERVER 67
#define DHCP6_CLIENT 546
#define DHCP6_SERVER 547
#define IPPROTO_ICMPV6 58

/* Attached alone until everything else is, for the first time or for as long
 * as that fails: this host gets its addresses and answers who calls it, and
 * starts nothing.
 */
SEC("cgroup_skb/egress")
int not_ready(struct __sk_buff *skb)
{
	struct pkt p;
	int kind;

	if (skb->ifindex == LOOPBACK_IFINDEX)
		return 1;
	kind = parse(skb, 0, &p);
	if (kind == PKT_OTHER)
		return p.key.proto == IPPROTO_ICMP ||
		       p.key.proto == IPPROTO_ICMPV6;
	if (kind != PKT_WHOLE)
		return 0;
	if (p.key.proto == IPPROTO_UDP)
		return (p.key.sport == bpf_htons(DHCP_CLIENT) &&
			p.key.dport == bpf_htons(DHCP_SERVER)) ||
		       (p.key.sport == bpf_htons(DHCP6_CLIENT) &&
			p.key.dport == bpf_htons(DHCP6_SERVER));
	return !opens_connection(skb, &p);
}

char LICENSE[] SEC("license") = "GPL";
