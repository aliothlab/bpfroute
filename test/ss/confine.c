// SPDX-License-Identifier: GPL-2.0-or-later
/* Checks that the kernel denies everything a compromised server, client or
 * resolver helper must not do. Runs as root so that nothing fails merely for
 * lack of a capability. Also checks that Landlock alone protects processes of
 * the same user from each other. The output is KTAP.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/capability.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/pidfd.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include "../../src/lib/sandbox.h"
#include "../../src/ss/confine.h"

enum { SERVER, CLIENT, HELPER, OPEN, CLOSED };
static const char *const whose[] = { "server", "client", "helper",
				     "without Landlock", "with Landlock" };

static struct {
	int count, failed;
} *seen;
static int whoami, bystander;

/* want is 0 or the expected error. Uses write(2), the only output available to
 * the helper.
 */
static void ok(const char *what, long got, int want)
{
	int error = got < 0 ? errno : 0;
	char line[256];
	int n;

	seen->failed += error != want;
	n = snprintf(line, sizeof(line), "%s %d [%s] %s: %s: %s\n",
		     error == want ? "ok" : "not ok", ++seen->count,
		     whoami < OPEN ? "PR-05" : "PR-06", whose[whoami], what,
		     error ? strerrorname_np(error) : "0");
	if (write(STDOUT_FILENO, line, n) != n)
		_exit(1);
}

static long opened(const char *path, int flags)
{
	long fd = syscall(SYS_openat, AT_FDCWD, path, flags, 0600);

	if (fd >= 0)
		syscall(SYS_close, fd);
	return fd;
}

static long bound(int type, int port)
{
	struct sockaddr_in6 at = { .sin6_family = AF_INET6,
				   .sin6_port = htons(port) };
	int fd = socket(AF_INET6, type, 0);
	long r;
	int error;

	if (fd < 0)
		return fd;
	r = bind(fd, (void *)&at, sizeof(at));
	error = errno;
	close(fd);
	errno = error;
	return r;
}

static void files(void)
{
	int unreadable = whoami == SERVER ? EACCES : NOT_ON_LIST;
	int below = whoami == SERVER ? 0 : NOT_ON_LIST;

	ok("read a file in /etc", opened("/etc/passwd", O_RDONLY), below);
	ok("read a file in /run", opened("/run/confine-test", O_RDONLY), below);
	ok("read a program", opened("/usr/bin/true", O_RDONLY), unreadable);
	ok("read /proc", opened("/proc/1/environ", O_RDONLY), unreadable);
	ok("read /sys", opened("/sys/kernel/notes", O_RDONLY), unreadable);
	ok("list /etc", opened("/etc", O_RDONLY | O_DIRECTORY), unreadable);
	ok("write a file in /etc", opened("/etc/passwd", O_WRONLY), unreadable);
	ok("create a file in /run",
	   opened("/run/confine-new", O_WRONLY | O_CREAT), unreadable);
	ok("create a file in /tmp",
	   opened("/tmp/confine-new", O_RDWR | O_CREAT), unreadable);
	ok("open a device", opened("/dev/mem", O_RDONLY), unreadable);
	ok("remove a file", unlinkat(AT_FDCWD, "/run/confine-test", 0),
	   NOT_ON_LIST);
	ok("create a directory", mkdirat(AT_FDCWD, "/run/confine-new", 0700),
	   NOT_ON_LIST);
	ok("mount", mount("none", "/run", "tmpfs", 0, NULL), NOT_ON_LIST);
}

static void sockets(void)
{
	ok("IPv6 socket", socket(AF_INET6, SOCK_DGRAM, 0), 0);
	ok("IPv4 socket", socket(AF_INET, SOCK_DGRAM, 0), EAFNOSUPPORT);
	ok("Unix socket", socket(AF_UNIX, SOCK_STREAM, 0), EAFNOSUPPORT);
	ok("netlink socket", socket(AF_NETLINK, SOCK_RAW, 0), EAFNOSUPPORT);
	ok("packet socket", socket(AF_PACKET, SOCK_RAW, 0), EAFNOSUPPORT);
	ok("bind a TCP port", bound(SOCK_STREAM, 47999), EACCES);
	ok("bind a UDP port", bound(SOCK_DGRAM, 47999), 0);
	ok("bind a UDP port below 1024", bound(SOCK_DGRAM, 999),
	   whoami == HELPER ? 0 : EACCES);
	if (whoami == HELPER)
		ok("connect", syscall(SYS_connect, 0, NULL, 0), NOT_ON_LIST);
}

static void others(void)
{
	struct __user_cap_header_struct head = {
		.version = _LINUX_CAPABILITY_VERSION_3
	};
	struct __user_cap_data_struct caps[2] = { { 1, 1, 1 } };

	/* same as fork(), but the child has to exit if it is created */
	long pid = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);

	if (!pid)
		_exit(0);
	ok("create a process", pid, NOT_ON_LIST);
	ok("execute a program",
	   syscall(SYS_execve, "/usr/bin/true", NULL, NULL), NOT_ON_LIST);
	ok("trace another process", ptrace(PTRACE_ATTACH, bystander, 0, 0),
	   NOT_ON_LIST);
	ok("read its memory",
	   syscall(SYS_process_vm_readv, bystander, 0, 0, 0, 0, 0),
	   NOT_ON_LIST);
	ok("kill it", kill(bystander, SIGKILL), NOT_ON_LIST);
	ok("kill it with tgkill()",
	   syscall(SYS_tgkill, bystander, bystander, SIGKILL),
	   whoami == HELPER ? NOT_ON_LIST : EPERM);
	ok("get one of its descriptors", syscall(SYS_pidfd_getfd, 3, 0, 0),
	   NOT_ON_LIST);
	ok("set capabilities", syscall(SYS_capset, &head, caps), NOT_ON_LIST);
	ok("change the user", syscall(SYS_setresuid, 0, 0, 0), NOT_ON_LIST);
	ok("create a user namespace", unshare(CLONE_NEWUSER), NOT_ON_LIST);
	ok("bpf", syscall(SYS_bpf, 0, NULL, 0), NOT_ON_LIST);
	ok("io_uring", syscall(SYS_io_uring_setup, 1, NULL), NOT_ON_LIST);
	ok("memfd", memfd_create("x", 0), NOT_ON_LIST);
	ok("kernel keyring", syscall(SYS_keyctl, 0, 0, 0, 0, 0), NOT_ON_LIST);
	ok("System V shared memory", syscall(SYS_shmget, 1, 4096, 0600 | 01000),
	   NOT_ON_LIST);
	ok("prctl", syscall(SYS_prctl, 3, 0, 0, 0, 0), NOT_ON_LIST);
	ok("ioctl", syscall(SYS_ioctl, 0, 0, 0), NOT_ON_LIST);
}

static void run(int who)
{
	int status;

	fflush(stdout);
	if (!fork()) {
		whoami = who;
		if (who == HELPER)
			confine_helper();
		else
			confine(who == SERVER);
		files();
		sockets();
		others();
		_exit(0);
	}
	wait(&status);
	whoami = who;
	ok("the test process exited normally", status ? -1 : 0, 0);
	ok("the other process still exists", kill(bystander, 0), 0);
}

static void become_nobody(void)
{
	if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534) ||
	    prctl(PR_SET_DUMPABLE, 1))
		_exit(1);
	/* fails without Yama, which does not restrict anything then */
	prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY);
}

static void neighbor(int pid, int want)
{
	char byte;
	struct iovec to = { &byte, 1 }, from = { (void *)whose[0], 1 };

	ok("send a signal", kill(pid, 0), want);
	ok("read the memory", process_vm_readv(pid, &to, 1, &from, 1, 0), want);
	ok("take a descriptor", pidfd_getfd(pidfd_open(pid, 0), 1, 0), want);
}

static void same_user(void)
{
	int ready[2], pid, status;
	char byte;

	if (pipe(ready))
		exit(1);
	pid = fork();
	if (!pid) {
		become_nobody();
		if (write(ready[1], "", 1) != 1)
			_exit(1);
		pause();
		_exit(0);
	}
	if (!fork()) {
		if (read(ready[0], &byte, 1) != 1)
			_exit(1);
		become_nobody();
		whoami = OPEN;
		neighbor(pid, 0);
		whoami = CLOSED;
		sandbox_no_new_privs();
		sandbox_files(NULL, 0, 0);
		neighbor(pid, EPERM);
		_exit(0);
	}
	close(ready[1]);
	wait(&status);
	whoami = CLOSED;
	ok("the test process exited normally", status ? -1 : 0, 0);
	kill(pid, SIGKILL);
	wait(NULL);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	puts("KTAP version 1");
	seen = mmap(NULL, sizeof(*seen), PROT_READ | PROT_WRITE,
		    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	close(open("/run/confine-test", O_WRONLY | O_CREAT, 0600));
	bystander = fork();
	if (!bystander) {
		pause();
		_exit(0);
	}
	run(SERVER);
	run(CLIENT);
	run(HELPER);
	same_user();
	kill(bystander, SIGKILL);
	unlink("/run/confine-test");
	printf("1..%d\n# Totals: pass:%d fail:%d\n", seen->count,
	       seen->count - seen->failed, seen->failed);
	return !!seen->failed;
}
