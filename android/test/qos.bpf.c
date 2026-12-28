// SPDX-License-Identifier: GPL-2.0-or-later
/* What the rules of Qualcomm do to what leaves by a mobile network, in the chain
 * POSTROUTING of the table mangle: qcom_qos_reset_POSTROUTING takes every mark away,
 * and one of qcom_qos_filter_POSTROUTING puts the number of the bearer there. This is
 * after the route was chosen and before the interface has the packet. world.py puts the
 * number of the interface in place of this one.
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
