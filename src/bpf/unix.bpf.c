// SPDX-License-Identifier: GPL-2.0-only
/* unix(): connect() to a socket in the file system. */
#include <linux/un.h>
#include "identity.h"

/* What dns says of a process that connects to a socket in the file system:
 * its first rule that holds and does not hijack.
 */
static __noinline __u8 unix_verdict(__u64 matched)
{
	__u32 i;

	for (i = 0; i < RULE_MAX; i++) {
		if (i >= cfg.ndns)
			break;
		if (dns_rules[i].out != DNS_HIJACK &&
		    (matched & dns_rules[i].match) == dns_rules[i].match)
			return dns_rules[i].out;
	}
	return DNS_PASS;
}

_Static_assert(UNIX_PATH == sizeof(((struct sockaddr_un *)0)->sun_path),
	       "UNIX_PATH");

/* The address is the one the process passed to connect(), in the layout the
 * kernel gives user space. Only the processes of this network namespace are
 * judged, as with the sockets of the other programs.
 */
SEC("lsm/socket_connect")
int unix_connect(__u64 *ctx)
{
	const char *address = (const char *)ctx[1];
	int named = (int)ctx[2] - (int)offsetof(struct sockaddr_un, sun_path);
	struct task_struct *task;
	struct unix_path path = {};
	struct sock_info who = {};
	const struct cred *cred;
	struct nsproxy *ns;
	struct net *net;
	__u16 family = 0;
	bool over = false;
	__u64 *bits;
	__u32 i;

	if (named < 2 || named > UNIX_PATH)
		return 0;
	if (bpf_probe_read_kernel(&family, sizeof(family), address) ||
	    family != AF_UNIX)
		return 0;
	if (bpf_probe_read_kernel(path.s, named,
				  address + offsetof(struct sockaddr_un,
						     sun_path)))
		return 0;
	for (i = 0; i < UNIX_PATH; i++) {
		if (over)
			path.s[i] = 0;
		else if (!path.s[i])
			over = true;
	}
	bits = bpf_map_lookup_elem(&by_unix, &path);
	if (!bits)
		return 0;

	task = bpf_get_current_task_btf();
	ns = task->nsproxy;
	net = ns ? ns->net_ns : NULL;
	if (!net || net->net_cookie != cfg.netns)
		return 0;
	cred = task->cred;
	if (cred) {
		who.uid = cred->fsuid.val;
		who.gid = cred->fsgid.val;
	}
	read_proc(task, who.program.proc);
	who.program.cgroup = bpf_get_current_cgroup_id();
	if (unix_verdict(*bits | identity_bits(&who)) == DNS_REJECT)
		return -ECONNREFUSED;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
