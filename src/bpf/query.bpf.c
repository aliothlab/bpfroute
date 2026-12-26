// SPDX-License-Identifier: GPL-2.0-only
#include "policy.h"

/* `bpfroute route`: the outbound of a connection to a destination from a
 * process that no condition names and that is in the caller's cgroup, by the
 * code that decides it for packets.
 * It is only ever run by hand, with the destination in place of a packet.
 */
SEC("tc")
int route(struct __sk_buff *skb)
{
	__u64 who = bpf_get_current_cgroup_id();
	struct endpoint dst;
	int ret;

	if (bpf_skb_load_bytes(skb, 0, &dst, sizeof(dst)))
		return OUT_REJECT;
	ret = stays_here(&dst.ip) ? OUT_LOCAL :
				    route_of(dst_bits(&dst.ip, dst.port,
						      IPPROTO_TCP, who, false));
	if (domain_bits(&dst.ip, who, false))
		ret |= ROUTE_RECORDED;
	return ret;
}

char LICENSE[] SEC("license") = "GPL";
