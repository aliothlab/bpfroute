// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE
#define pr_fmt(...) "confine: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include "confine.h"
#include "lib/compiler.h"
#include "lib/log.h"

#if defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#else
#error "no system call filter for this architecture"
#endif

static const int calls[] = {
	SYS_epoll_pwait, SYS_epoll_ctl, SYS_accept4, SYS_connect, SYS_bind,
	SYS_shutdown, SYS_close, SYS_getsockopt, SYS_setsockopt,
	SYS_getsockname, SYS_read, SYS_write, SYS_readv, SYS_writev,
	SYS_recvfrom, SYS_sendto, SYS_recvmsg, SYS_sendmsg, SYS_recvmmsg,
	SYS_sendmmsg,
#ifdef SYS_epoll_wait
	SYS_epoll_wait,
#endif
	/* required by glibc and libcrypto */
	SYS_brk, SYS_mmap, SYS_munmap, SYS_mremap, SYS_madvise, SYS_futex,
	SYS_getrandom, SYS_clock_gettime, SYS_restart_syscall, SYS_rt_sigreturn,
	SYS_rt_sigprocmask, SYS_getpid, SYS_gettid, SYS_tgkill, SYS_exit_group,
#ifdef __BIONIC__
	/* exit() of Android's C library writes to a list that it keeps read-only */
	SYS_mprotect,
#endif
/* the last four are only for servers, to read files */
#define CALLS_SERVER 4
	SYS_openat, SYS_newfstatat, SYS_fstat, SYS_lseek
};

static const int helper_calls[] = { SYS_read,	   SYS_write,	   SYS_sendmsg,
				    SYS_bind,	   SYS_setsockopt, SYS_close,
				    SYS_exit_group };

/* Only allow the listed system calls, and socket() only for AF_INET6, which
 * also covers IPv4.
 */
static void filter_calls(const int *call, size_t n)
{
	struct sock_filter f[ARRAY_SIZE(calls) + 10] = {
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

	for (i = 0; i < n; i++)
		f[4 + i] = (struct sock_filter)BPF_JUMP(
			BPF_JMP | BPF_JEQ | BPF_K, call[i],
			n - i + ARRAY_SIZE(end) - 2, 0);
	memcpy(f + 4 + n, end, sizeof(end));
	if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog))
		die("seccomp: %s", strerror(errno));
}

/* The kernels of Android phones have no landlock. A client opens no file anyway: the
 * calls for it are among those refused below.
 */
#ifdef __BIONIC__
#define no_files(server) ((void)(server))
#else
static void allow_access(int ruleset, const char *path, __u64 access)
{
	struct landlock_path_beneath_attr rule = {
		.allowed_access = access,
		.parent_fd = open(path, O_PATH | O_CLOEXEC),
	};

	if (rule.parent_fd < 0 || syscall(SYS_landlock_add_rule, ruleset,
					  LANDLOCK_RULE_PATH_BENEATH, &rule, 0))
		die("landlock: %s: %s", path, strerror(errno));
	close(rule.parent_fd);
}

static void no_files(bool server)
{
	struct landlock_ruleset_attr attr = {
		.handled_access_fs = (LANDLOCK_ACCESS_FS_RESOLVE_UNIX << 1) - 1,
		.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP,
		.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET |
			  LANDLOCK_SCOPE_SIGNAL,
	};
	int ruleset =
		syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);

	if (ruleset < 0)
		die("landlock: %s", strerror(errno));
	if (server) {
		allow_access(ruleset, "/etc", LANDLOCK_ACCESS_FS_READ_FILE);
		allow_access(ruleset, "/run", LANDLOCK_ACCESS_FS_READ_FILE);
	}
	if (syscall(SYS_landlock_restrict_self, ruleset, 0))
		die("landlock: %s", strerror(errno));
	close(ruleset);
}
#endif

/* The sanitizers need system calls that are not allowed. */
#ifdef SANITIZED
#define filter_calls(call, n) ((void)(filter_calls), (void)(call), (void)(n))
#define no_files(server) ((void)(no_files), (void)(server))
#endif

static void set_no_new_privs(void)
{
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
		die("no_new_privs: %s", strerror(errno));
}

void confine(bool server)
{
	struct __user_cap_header_struct head = {
		.version = _LINUX_CAPABILITY_VERSION_3
	};
	struct __user_cap_data_struct none[2] = {};

	set_no_new_privs();
	no_files(server);
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) ||
	    syscall(SYS_capset, &head, none))
		die("failed to drop capabilities: %s", strerror(errno));
	filter_calls(calls, ARRAY_SIZE(calls) - (server ? 0 : CALLS_SERVER));
}

void confine_helper(void)
{
	set_no_new_privs();
	no_files(false);
	filter_calls(helper_calls, ARRAY_SIZE(helper_calls));
}
