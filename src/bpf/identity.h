/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Who a socket belongs to: user, group, program, cgroup. */
#ifndef BPF_IDENTITY_H
#define BPF_IDENTITY_H

#include "kernel.h"
#include "abi.h"
#include "address.h"
#include "config.h"
#include "count.h"
#include "maps.h"
#include "policy.h"

/* The name of the file the process runs, if it fits. */
static __always_inline void read_proc(struct task_struct *task, char *name)
{
	struct mm_struct *mm = task->mm;
	char buf[PROC_NAME + 8] = {};
	struct file *exe;
	long n;

	if (!mm)
		return;
	exe = mm->exe_file;
	if (!exe)
		return;
	n = bpf_probe_read_kernel_str(buf, PROC_NAME + 1,
				      exe->f_path.dentry->d_name.name);
	if (n > 1 && n <= PROC_NAME)
		__builtin_memcpy(name, buf, PROC_NAME);
}

static __always_inline __u64 process_id(struct task_struct *task)
{
	struct task_struct *leader = task->group_leader;
	__u64 began = leader ? leader->start_boottime : 0;

	return PROCESS_ID(task->tgid, began);
}

static __always_inline void set_program(struct sock_info *info,
					struct task_struct *task)
{
	read_proc(task, info->program.proc);
	info->program.cgroup = task->cgroups->dfl_cgrp->kn->id;
	info->process = process_id(task);
	info->pid = task->tgid;
}

/* Of a socket of this network namespace, by the file that it has. */
static __always_inline void set_owner(struct sock_info *info,
				      const struct cred *cred)
{
	info->uid = cred->fsuid.val;
	info->gid = cred->fsgid.val;
	info->kind = SOCK_NETNS_SELF;
	info->config = cfg.id;
}

/* The identity a socket's file gets: the creating thread's fsuid and fsgid. */
static __noinline __maybe_unused int set_identity(struct sock_info *info,
						  __u64 netns)
{
	struct task_struct *task = bpf_get_current_task_btf();
	const struct cred *cred = task->cred;

	if (cred) {
		info->uid = cred->fsuid.val;
		info->gid = cred->fsgid.val;
	}
	info->config = cfg.id;
	if (netns != cfg.netns) {
		info->kind = SOCK_NETNS_OTHER;
		return 0;
	}
	info->kind = SOCK_NETNS_SELF;
	set_program(info, task);
	info->bits = identity_bits(info);
	return 0;
}

/* A socket made under an earlier configuration gets today's conditions. Only
 * for who has the socket locked: while programs are exchanged, those of the
 * other configuration do the same.
 */
static __always_inline void refresh(struct sock_info *info)
{
	if (info->config == cfg.id || info->kind != SOCK_NETNS_SELF)
		return;
	info->bits = identity_bits(info);
	info->config = cfg.id;
}

/* The program that addresses were answered to besides the process, none for a
 * device.
 */
static __always_inline const struct program *
asking_program(const struct sock_info *info)
{
	return info->device ? NULL : &info->program;
}

static __always_inline void local_address(struct ip *ip,
					  const struct sock_common *skc)
{
	if (skc->skc_family == AF_INET)
		map4(ip, skc->skc_rcv_saddr);
	else
		__builtin_memcpy(ip, &skc->skc_v6_rcv_saddr, sizeof(*ip));
}

/* The proxy's own sockets are the ones bound to any address or to one of this
 * host's; those it answers from are bound to the remote's.
 */
static __always_inline bool bound_here(const struct ip *ip)
{
	return is_zero(ip) || (is_v4(ip) && !ip->a[3]) || addr_is_local(ip);
}

static __always_inline void sock_address(struct bpf_sock *sk, struct ip *ip)
{
	ip->a[0] = sk->src_ip6[0];
	ip->a[1] = sk->src_ip6[1];
	ip->a[2] = sk->src_ip6[2];
	ip->a[3] = sk->src_ip6[3];
	if (sk->family == AF_INET)
		map4(ip, sk->src_ip4);
}

static __always_inline bool sock_bound_here(struct bpf_sock *sk)
{
	struct ip ip;

	sock_address(sk, &ip);
	return bound_here(&ip);
}

/* Who listens on an outbound's port is its proxy; with an owner named, only
 * the owner's sockets are.
 */
static __always_inline struct outbound *proxy_on(__u16 port, __u32 uid,
						 __u8 *out)
{
	__u8 *o = bpf_map_lookup_elem(&proxy_ports, &port), one = 1;
	struct outbound *ob;

	if (!o)
		return NULL;
	ob = proxy(*o);
	if (!ob || (ob->owned && ob->owner != uid))
		return NULL;
	if (bpf_map_update_elem(&proxy_uids, &uid, &one, BPF_ANY))
		count(STAT_INSERT_FAILED);
	*out = *o;
	return ob;
}

#endif
