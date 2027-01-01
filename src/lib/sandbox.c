// SPDX-License-Identifier: GPL-2.0-or-later
/* Landlock, capabilities and seccomp, see sandbox.h. */
#define _GNU_SOURCE
#define pr_fmt(...) "sandbox: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include "compiler.h"
#include "log.h"
#include "sandbox.h"

#if defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#else
#error "no system call filter for this architecture"
#endif

void sandbox_no_new_privs(void)
{
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
		die("no_new_privs: %s", strerror(errno));
}

static void allow_path(int ruleset, const struct sandbox_path *p)
{
	struct landlock_path_beneath_attr rule = {
		.allowed_access = p->access,
		.parent_fd = open(p->path, O_PATH | O_CLOEXEC),
	};

	if (rule.parent_fd < 0)
		return;
	if (syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH,
		    &rule, 0))
		die("landlock: %s: %s", p->path, strerror(errno));
	close(rule.parent_fd);
}

void sandbox_files(const struct sandbox_path *paths, size_t n, __u64 net)
{
	struct landlock_ruleset_attr attr = {
		.handled_access_fs = (LANDLOCK_ACCESS_FS_RESOLVE_UNIX << 1) - 1,
		.handled_access_net = net,
		.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET |
			  LANDLOCK_SCOPE_SIGNAL,
	};
	int ruleset =
		syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
	size_t i;

	if (ruleset < 0)
		die("landlock: %s", strerror(errno));
	for (i = 0; i < n; i++)
		allow_path(ruleset, &paths[i]);
	if (syscall(SYS_landlock_restrict_self, ruleset, 0))
		die("landlock: %s", strerror(errno));
	close(ruleset);
}

void sandbox_no_capabilities(void)
{
	struct __user_cap_header_struct head = {
		.version = _LINUX_CAPABILITY_VERSION_3
	};
	struct __user_cap_data_struct none[2] = {};

	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) ||
	    syscall(SYS_capset, &head, none))
		die("failed to drop capabilities: %s", strerror(errno));
}

void sandbox_calls(const int *calls, size_t n)
{
	struct sock_filter f[SANDBOX_CALLS + 10] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
	};
	const struct sock_filter end[] = {
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socket, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | NOT_ON_LIST),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, args)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EAFNOSUPPORT),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = { 4 + n + ARRAY_SIZE(end), f };
	size_t i;

	if (n > SANDBOX_CALLS)
		die("too many system calls");
	for (i = 0; i < n; i++)
		f[4 + i] = (struct sock_filter)BPF_JUMP(
			BPF_JMP | BPF_JEQ | BPF_K, calls[i],
			n - i + ARRAY_SIZE(end) - 2, 0);
	memcpy(f + 4 + n, end, sizeof(end));
	if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog))
		die("seccomp: %s", strerror(errno));
}
