/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BPF_KERNEL_H
#define BPF_KERNEL_H

/* What every program needs comes with this file. */
/* IWYU pragma: begin_exports */
#include <stdbool.h>
#include <stddef.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
/* IWYU pragma: end_exports */

#define __maybe_unused __attribute__((__unused__))

/* for sparse, which tells __be32 from __u32: this change of type is meant */
#ifdef __CHECKER__
#define __force __attribute__((__force__))
#else
#define __force
#endif

/* A word that another CPU may be writing is read once and whole. */
#define READ_ONCE(x) (*(const volatile typeof(x) *)&(x))

/* without knowing how both are aligned the compiler copies single bytes */
#define copy_aligned(to, from, size, align)                   \
	__builtin_memcpy(__builtin_assume_aligned(to, align), \
			 __builtin_assume_aligned(from, align), size)

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOL_SOCKET 1
#define SO_MARK 36
#define TCP_LISTEN 10
#define EPERM 1
#define E2BIG 7
#define EEXIST 17
#define EINVAL 22
#define ENOPROTOOPT 92
#define ENETUNREACH 101
#define ECONNREFUSED 111

struct sockaddr_unsized;

/* The kernel fields read here, found by name when the program is loaded. */
#pragma clang attribute push(__attribute__((preserve_access_index)), \
			     apply_to = record)
struct cred {
	struct {
		__u32 val;
	} fsuid;
	struct {
		__u32 val;
	} fsgid;
};

struct qstr {
	const unsigned char *name;
};

struct dentry {
	struct qstr d_name;
};

struct path {
	struct dentry *dentry;
};

struct file {
	struct path f_path;
	const struct cred *f_cred;
};

struct mm_struct {
	struct file *exe_file;
};

struct net {
	__u64 net_cookie;
};

struct nsproxy {
	struct net *net_ns;
};

struct kernfs_node {
	__u64 id;
};

struct cgroup_root {
	int hierarchy_id;
};

struct cgroup {
	struct kernfs_node *kn;
	struct cgroup_root *root;
};

struct css_set {
	struct cgroup *dfl_cgrp;
};

struct task_struct {
	int tgid;
	__u64 start_boottime;
	struct task_struct *group_leader;
	const struct cred *cred;
	struct mm_struct *mm;
	struct nsproxy *nsproxy;
	struct css_set *cgroups;
};

struct socket {
	struct file *file;
	struct sock *sk;
};

struct sock_common {
	__be32 skc_rcv_saddr;
	__u16 skc_num;
	unsigned short skc_family;
	unsigned char skc_state;
	struct {
		struct net *net;
	} skc_net;
	struct in6_addr skc_v6_rcv_saddr;
};

struct sock {
	struct sock_common __sk_common;
	struct socket *sk_socket;
	int sk_rx_dst_ifindex;
	__u16 sk_type;
};

struct inet_sock {
	struct sock sk;
};

struct udp_sock {
	struct inet_sock inet;
};

struct inet_connection_sock {
	struct inet_sock icsk_inet;
};

struct tcp_sock {
	struct inet_connection_sock inet_conn;
};

/* what a program at connect() or sendmsg() is handed as struct bpf_sock_addr */
struct bpf_sock_addr_kern {
	struct sockaddr_unsized *uaddr;
};

struct bpf_iter__task_file {
	struct task_struct *task;
	struct file *file;
};

struct bpf_iter__bpf_sk_storage_map {
	struct sock *sk;
	void *value;
};

struct bpf_iter__udp {
	struct udp_sock *udp_sk;
	__u32 uid;
};

struct bpf_iter__tcp {
	struct sock_common *sk_common;
	__u32 uid;
};

#pragma clang attribute pop

#endif
