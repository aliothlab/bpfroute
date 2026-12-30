// SPDX-License-Identifier: GPL-2.0-or-later
/* Emulates the rules of Qualcomm in mangle POSTROUTING for mobile networks:
 * qcom_qos_reset_POSTROUTING clears the mark, and a rule in
 * qcom_qos_filter_POSTROUTING sets it to the ID of the bearer. This happens
 * after routing and before the packet reaches the interface. world.py replaces
 * the interface index.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define UPLINK 0x51530000
#define BEARER 0x3ae0

SEC("cgroup_skb/egress")
int egress(struct __sk_buff *skb)
{
	if (skb->ifindex == UPLINK)
		skb->mark = BEARER;
	return 1;
}

char LICENSE[] SEC("license") = "GPL";
