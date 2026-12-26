// SPDX-License-Identifier: GPL-2.0-only
#include "identity.h"

/* `bpfroute route`: the outbound of a connection to a destination from the
 * caller, as if no condition named it, by the code that decides it for packets.
 * It is only ever run by hand, with the question in place of a packet.
 */
SEC("tc")
int route(struct __sk_buff *skb)
{
	__u64 process = process_id(bpf_get_current_task_btf());
	struct route_query query;
	const struct endpoint *dst = &query.to;

	if (bpf_skb_load_bytes(skb, 0, &query, sizeof(query)))
		return OUT_REJECT;
	if (addr_is_local(&dst->ip))
		return OUT_LOCAL;
	return route_of(dst_bits(&dst->ip, dst->port, IPPROTO_TCP, process,
				 &query.program));
}

char LICENSE[] SEC("license") = "GPL";
