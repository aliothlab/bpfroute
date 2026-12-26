// SPDX-License-Identifier: GPL-2.0-only
#include "identity.h"

/* `bpfroute route`: the outbound of a connection to a destination from the
 * caller, as if no condition named it, by the code that decides it for packets.
 * It is only ever run by hand, with the destination in place of a packet.
 */
SEC("tc")
int route(struct __sk_buff *skb)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u64 process = process_id(task);
	struct program program = {};
	struct endpoint dst;
	int ret;

	if (bpf_skb_load_bytes(skb, 0, &dst, sizeof(dst)))
		return OUT_REJECT;
	program.cgroup = bpf_get_current_cgroup_id();
	read_proc(task, program.proc);
	ret = addr_is_local(&dst.ip) ?
		      OUT_LOCAL :
		      route_of(dst_bits(&dst.ip, dst.port, IPPROTO_TCP, process,
					&program));
	if (domain_bits(&dst.ip, process, &program))
		ret |= ROUTE_RECORDED;
	return ret;
}

char LICENSE[] SEC("license") = "GPL";
