// SPDX-License-Identifier: GPL-2.0-only
#include "policy.h"

/* `bpfroute route`: the outbound of a connection to a destination from a
 * process that no condition names and that is in the caller's cgroup, by the
 * code that decides it for packets.
 * The arguments are the address in two halves and the port.
 */
SEC("raw_tp")
int route(struct bpf_raw_tracepoint_args *ctx)
{
	__u64 hi = ctx->args[0], lo = ctx->args[1];
	__be16 port = ctx->args[2];
	__u64 who = bpf_get_current_cgroup_id();
	struct ip dst;
	int ret;

	dst.a[0] = hi;
	dst.a[1] = hi >> 32;
	dst.a[2] = lo;
	dst.a[3] = lo >> 32;
	ret = stays_here(&dst) ?
		      OUT_LOCAL :
		      route_of(dst_bits(&dst, port, IPPROTO_TCP, who, false));
	if (domain_bits(&dst, who, false))
		ret |= ROUTE_RECORDED;
	return ret;
}

char LICENSE[] SEC("license") = "GPL";
