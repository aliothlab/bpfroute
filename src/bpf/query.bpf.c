// SPDX-License-Identifier: GPL-2.0-only
#include "policy.h"

/* `bpfroute route`: the outbound of a connection to a destination from somebody
 * that no condition names, by the code that decides it for packets. It is only
 * ever run by hand, with the question in place of a packet.
 */
SEC("tc")
int route(struct __sk_buff *skb)
{
	struct route_query query;

	if (bpf_skb_load_bytes(skb, 0, &query, sizeof(query)))
		return OUT_REJECT;
	if (addr_is_local(&query.to.ip))
		return OUT_LOCAL;
	return route_of(query.bits |
			to_bits(&query.to.ip, query.to.port, IPPROTO_TCP));
}

char LICENSE[] SEC("license") = "GPL";
