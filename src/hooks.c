// SPDX-License-Identifier: GPL-2.0-or-later
/* The two hooks whose arguments no interface for programs promises. The ones of
 * the running kernel are compared with the ones the programs read, by its own
 * description of its types.
 */
#define pr_fmt(...) "load: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <bpf/btf.h>
#include "hooks.h"
#include "lib/log.h"

#define ACTIVE_LSMS "/sys/kernel/security/lsm"

static const struct btf_type *skip_typedefs(const struct btf *btf, __u32 id)
{
	const struct btf_type *t = btf__type_by_id(btf, id);

	while (t && (btf_is_mod(t) || btf_is_typedef(t)))
		t = btf__type_by_id(btf, t->type);
	return t;
}

static bool points_to(const struct btf *btf, __u32 id, const char *name)
{
	const struct btf_type *t = skip_typedefs(btf, id);

	t = t && btf_is_ptr(t) ? skip_typedefs(btf, t->type) : NULL;
	return t && btf_is_struct(t) &&
	       !strcmp(btf__name_by_offset(btf, t->name_off), name);
}

/* unix() is judged where the kernel asks its security modules about a
 * connect(). That needs the BPF module among the active ones, or the program
 * would be attached and never asked; and the hook's arguments as this program
 * reads them: the socket, the address, its length.
 */
void hooks_check_connect(void)
{
	char lsms[512] = "", *lsm, *save;
	int fd = open(ACTIVE_LSMS, O_RDONLY | O_CLOEXEC), id;
	const struct btf_param *arg;
	const struct btf_type *t;
	bool active = false;
	struct btf *btf;

	if (fd < 0 || read(fd, lsms, sizeof(lsms) - 1) < 0)
		die(ACTIVE_LSMS ": %s", strerror(errno));
	close(fd);
	for (lsm = strtok_r(lsms, ",\n", &save); lsm;
	     lsm = strtok_r(NULL, ",\n", &save))
		active |= !strcmp(lsm, "bpf");
	if (!active)
		die("unix() needs the kernel's BPF security module: bpf is not in " ACTIVE_LSMS
		    " (kernel parameter lsm=)");

	btf = btf__load_vmlinux_btf();
	if (!btf)
		die("kernel BTF: %s", strerror(errno));
	id = btf__find_by_name_kind(btf, "bpf_lsm_socket_connect",
				    BTF_KIND_FUNC);
	t = id > 0 ? btf__type_by_id(btf, btf__type_by_id(btf, id)->type) :
		     NULL;
	if (!t || !btf_is_func_proto(t) || btf_vlen(t) != 3)
		die("unix(): this kernel's socket_connect hook is not the one this program knows");
	arg = btf_params(t);
	t = skip_typedefs(btf, arg[2].type);
	if (!points_to(btf, arg[0].type, "socket") ||
	    !points_to(btf, arg[1].type, "sockaddr") || !t || !btf_is_int(t) ||
	    t->size != sizeof(int))
		die("unix(): this kernel's socket_connect hook is not the one this program knows");
	btf__free(btf);
}

/* unit() is judged from what the kernel tells of a new cgroup: the cgroup
 * and its path. The verifier holds the program to the first; the second is
 * checked here.
 */
void hooks_check_cgroup(void)
{
	struct btf *btf = btf__load_vmlinux_btf();
	const struct btf_type *t, *path = NULL;
	int id;

	if (!btf)
		die("kernel BTF: %s", strerror(errno));
	id = btf__find_by_name_kind(btf, "btf_trace_cgroup_mkdir",
				    BTF_KIND_TYPEDEF);
	t = id > 0 ? skip_typedefs(btf, id) : NULL;
	t = t && btf_is_ptr(t) ? btf__type_by_id(btf, t->type) : NULL;
	if (t && btf_is_func_proto(t) && btf_vlen(t) == 3 &&
	    points_to(btf, btf_params(t)[1].type, "cgroup"))
		path = skip_typedefs(btf, btf_params(t)[2].type);
	path = path && btf_is_ptr(path) ? skip_typedefs(btf, path->type) : NULL;
	if (!path || !btf_is_int(path) || path->size != sizeof(char))
		die("unit(): this kernel's cgroup_mkdir tracepoint is not the one this program knows");
	btf__free(btf);
}
