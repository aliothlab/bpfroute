// SPDX-License-Identifier: GPL-2.0-or-later
/* Owners of sockets created before the programs were loaded. The first two
 * programs are run in order at startup.
 *
 * The kernel does not record which process created a socket. All processes that
 * hold it obtained it from the creator, usually through fork(), so the one that
 * started first is taken as the owner. PIDs cannot be compared because they
 * wrap around.
 *
 * The owner is only known after all tasks have been visited, while the sockets
 * may already be in use. The result is therefore collected in a separate map
 * and applied in a second step.
 */
#include "kernel.h"
#include "abi.h"
#include "count.h"
#include "event.h"
#include "identity.h"
#include "maps.h"
#include "policy.h"
#include "report.h"

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct sock_info);
} found SEC(".maps");

static __always_inline bool older(struct sock *sk)
{
	__u16 family = sk->__sk_common.skc_family, type = sk->sk_type;

	return (family == AF_INET || family == AF_INET6) &&
	       (type == SOCK_STREAM || type == SOCK_DGRAM) &&
	       sk->__sk_common.skc_net.net->net_cookie == cfg.netns &&
	       !bpf_sk_storage_get(&sock_info, sk, NULL, 0);
}

/* Visit all open files. Exiting processes no longer have an executable. */
SEC("iter/task_file")
int socket_files(struct bpf_iter__task_file *ctx)
{
	struct task_struct *task = ctx->task;
	struct file *file = ctx->file;
	const struct cred *cred;
	struct sock_info *info;
	struct socket *sock;
	struct sock *sk;
	__u64 process;

	if (!task || !file || !task->mm)
		return 0;
	sock = bpf_sock_from_file(file);
	sk = sock ? sock->sk : NULL;
	cred = file->f_cred;
	if (!sk || !cred || !older(sk))
		return 0;
	info = bpf_sk_storage_get(&found, sk, NULL,
				  BPF_SK_STORAGE_GET_F_CREATE);
	if (!info) {
		count(STAT_NO_STORAGE);
		return 0;
	}
	process = process_id(task);
	if (info->process &&
	    PROCESS_BEGAN(info->process) <= PROCESS_BEGAN(process))
		return 0;
	__builtin_memset(&info->program, 0, sizeof(info->program));
	set_owner(info, cred);
	set_program(info, task);
	return 0;
}

/* Sockets used in the meantime already have an owner, which is kept. */
SEC("iter/bpf_sk_storage_map")
int socket_owners(struct bpf_iter__bpf_sk_storage_map *ctx)
{
	struct sock_info *info = ctx->value;
	struct sock *sk = ctx->sk;

	if (!sk || !info)
		return 0;
	info->bits = identity_bits(info);
	if (!bpf_sk_storage_get(&sock_info, sk, info,
				BPF_SK_STORAGE_GET_F_CREATE))
		count(STAT_NO_STORAGE);
	bpf_sk_storage_delete(&found, sk);
	return 0;
}

/* Report all listening sockets to the monitor. An MPTCP listener is found
 * through the socket of the process, which has the same address as the kernel's
 * listening subflow.
 */
SEC("iter/bpf_sk_storage_map")
int listeners(struct bpf_iter__bpf_sk_storage_map *ctx)
{
	struct sock_info *info = ctx->value;
	struct flow_event *event;
	struct sock *sk = ctx->sk;

	if (!sk || !info || info->kind != SOCK_NETNS_SELF ||
	    READ_ONCE(sk->__sk_common.skc_state) != TCP_LISTEN)
		return 0;
	event = event_reserve(EVENT_LISTEN);
	if (!event)
		return 0;
	event_set_sock(event, info, identity_bits(info));
	event->cookie = bpf_get_socket_cookie(sk);
	local_address(&event->key.daddr, &sk->__sk_common);
	event->key.dport = bpf_htons(sk->__sk_common.skc_num);
	event_submit(event);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
