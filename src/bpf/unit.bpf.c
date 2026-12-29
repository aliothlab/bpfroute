// SPDX-License-Identifier: GPL-2.0-or-later
/* unit(): the cgroups made after the programs were loaded. */
#include "kernel.h"
#include "config.h"
#include "entry.h"
#include "maps.h"

struct cgroup_path {
	char s[CGROUP_PATH];
	struct unit_name name;
	__u32 len;
	__u64 bits;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cgroup_path);
} cgroup_path SEC(".maps");

static long path_byte(__u64 i, void *unused)
{
	struct cgroup_path *p =
		bpf_map_lookup_elem(&cgroup_path, &(__u32){ 0 });
	__u64 *more;
	char c;

	(void)unused;
	if (!p || i >= CGROUP_PATH)
		return 1;
	c = p->s[i];
	if (c && c != '/') {
		if (p->len < UNIT_NAME - 1)
			p->name.s[p->len] = c;
		if (p->len < UNIT_NAME)
			p->len++;
		return 0;
	}
	if (p->len && p->len < UNIT_NAME) {
		more = bpf_map_lookup_elem(&by_unit, &p->name);
		if (more)
			p->bits |= *more;
	}
	__builtin_memset(&p->name, 0, sizeof(p->name));
	p->len = 0;
	return !c;
}

/* The kernel calls this before the new cgroup can be seen, so before
 * anything can be put in it. It hands over at most CGROUP_PATH - 1 bytes of
 * the path; one that fills them may be cut short and is not judged.
 */
SEC("tp_btf/cgroup_mkdir")
int cgroup_mkdir(__u64 *ctx)
{
	struct cgroup *cgrp = (struct cgroup *)ctx[0];
	struct cgroup_path *p =
		bpf_map_lookup_elem(&cgroup_path, &(__u32){ 0 });
	struct cgroup_root *root = cgrp->root;
	struct kernfs_node *kn = cgrp->kn;
	__u64 id;
	long n;

	if (!p || !root || root->hierarchy_id || !kn)
		return 0;
	n = bpf_probe_read_kernel_str(p->s, sizeof(p->s), (const char *)ctx[1]);
	if (n < 2 || n >= CGROUP_PATH)
		return 0;
	__builtin_memset(&p->name, 0, sizeof(p->name));
	p->len = 0;
	p->bits = 0;
	bpf_loop(n, path_byte, NULL, 0);
	if (!p->bits)
		return 0;
	id = kn->id;
	noted_add(&by_cgroup, &id, &p->bits);
	return 0;
}

SEC("tp_btf/cgroup_rmdir")
int cgroup_rmdir(__u64 *ctx)
{
	struct cgroup *cgrp = (struct cgroup *)ctx[0];
	struct cgroup_root *root = cgrp->root;
	struct kernfs_node *kn = cgrp->kn;
	__u64 id;

	if (!root || root->hierarchy_id || !kn)
		return 0;
	id = kn->id;
	bpf_map_delete_elem(&by_cgroup, &id);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
