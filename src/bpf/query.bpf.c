// SPDX-License-Identifier: GPL-2.0-only
#include "policy.h"

/* `bpfroute route`: the outbound of a connection to a destination from a
 * process that no condition names, by the code that decides it for packets.
 * The arguments are the address in two halves and the port.
 */
SEC("raw_tp")
int route(struct bpf_raw_tracepoint_args *ctx)
{
	__u64 hi = ctx->args[0], lo = ctx->args[1];
	__be16 port = ctx->args[2];
	struct record record;
	struct ip dst;
	int ret;

	dst.a[0] = hi;
	dst.a[1] = hi >> 32;
	dst.a[2] = lo;
	dst.a[3] = lo >> 32;
	ret = stays_here(&dst) ? OUT_LOCAL :
				 route_of(dst_bits(&dst, port, IPPROTO_TCP));
	if (lru_lookup(&records, &dst, &record))
		ret |= ROUTE_RECORDED;
	return ret;
}

char LICENSE[] SEC("license") = "GPL";
