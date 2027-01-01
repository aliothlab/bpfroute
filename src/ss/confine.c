// SPDX-License-Identifier: GPL-2.0-or-later
/* Sandbox of the servers, the client and its helper process. */
#include <sys/syscall.h>
#include "confine.h"
#include "lib/compiler.h"
#include "lib/sandbox.h"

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
/* the last four are only for servers, to read files */
#define CALLS_SERVER 4
	SYS_openat, SYS_newfstatat, SYS_fstat, SYS_lseek
};

static const int helper_calls[] = { SYS_read,	   SYS_write,	   SYS_sendmsg,
				    SYS_bind,	   SYS_setsockopt, SYS_close,
				    SYS_exit_group };

/* The sanitizers need system calls that are not allowed. */
#ifdef SANITIZED
#define sandbox_calls(calls, n) ((void)(calls), (void)(n))
#define sandbox_files(paths, n, net) ((void)(paths), (void)(n), (void)(net))
#endif

void confine(bool server)
{
	static const struct sandbox_path paths[] = {
		{ "/etc", LANDLOCK_ACCESS_FS_READ_FILE },
		{ "/run", LANDLOCK_ACCESS_FS_READ_FILE },
	};

	sandbox_no_new_privs();
	sandbox_files(paths, server ? ARRAY_SIZE(paths) : 0,
		      LANDLOCK_ACCESS_NET_BIND_TCP);
	sandbox_no_capabilities();
	sandbox_calls(calls, ARRAY_SIZE(calls) - (server ? 0 : CALLS_SERVER));
}

void confine_helper(void)
{
	sandbox_no_new_privs();
	sandbox_files(NULL, 0, LANDLOCK_ACCESS_NET_BIND_TCP);
	sandbox_calls(helper_calls, ARRAY_SIZE(helper_calls));
}
