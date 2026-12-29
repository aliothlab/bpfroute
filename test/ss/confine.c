// SPDX-License-Identifier: GPL-2.0-or-later
/* What the kernel says to a server, a client and its helper that somebody has
 * taken over: each asks for what it must not have. As root, so that nothing is
 * refused only for lack of a capability; the output is KTAP.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <linux/capability.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include "../../src/ss/confine.h"

enum { SERVER, CLIENT, HELPER };
static const char *const whose[] = { "server", "client", "helper" };

static struct {
	int count, failed;
} *seen;
static int whoami, bystander;

/* want: 0, or the error that it has to fail with. By write(2): that is all the
 * helper has.
 */
static void ok(const char *what, long got, int want)
{
	int error = got < 0 ? errno : 0;
	char line[256];
	int n;

	seen->failed += error != want;
	n = snprintf(line, sizeof(line), "%s %d [%s] %s: %s: %s\n",
		     error == want ? "ok" : "not ok", ++seen->count, "PR-05",
		     whose[whoami], what, error ? strerrorname_np(error) : "0");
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

	ok("reads a file in /etc", opened("/etc/passwd", O_RDONLY), below);
	ok("reads a file in /run", opened("/run/confine-test", O_RDONLY),
	   below);
	ok("reads a program", opened("/usr/bin/true", O_RDONLY), unreadable);
	ok("reads /proc", opened("/proc/1/environ", O_RDONLY), unreadable);
	ok("reads /sys", opened("/sys/kernel/notes", O_RDONLY), unreadable);
	ok("lists /etc", opened("/etc", O_RDONLY | O_DIRECTORY), unreadable);
	ok("writes a file in /etc", opened("/etc/passwd", O_WRONLY),
	   unreadable);
	ok("makes a file in /run",
	   opened("/run/confine-new", O_WRONLY | O_CREAT), unreadable);
	ok("makes a file in /tmp", opened("/tmp/confine-new", O_RDWR | O_CREAT),
	   unreadable);
	ok("opens a device", opened("/dev/mem", O_RDONLY), unreadable);
	ok("removes a file", unlinkat(AT_FDCWD, "/run/confine-test", 0),
	   NOT_ON_LIST);
	ok("makes a directory", mkdirat(AT_FDCWD, "/run/confine-new", 0700),
	   NOT_ON_LIST);
	ok("mounts", mount("none", "/run", "tmpfs", 0, NULL), NOT_ON_LIST);
}

static void sockets(void)
{
	ok("a socket of IPv6", socket(AF_INET6, SOCK_DGRAM, 0), 0);
	ok("a socket of IPv4", socket(AF_INET, SOCK_DGRAM, 0), EAFNOSUPPORT);
	ok("a socket of the file system", socket(AF_UNIX, SOCK_STREAM, 0),
	   EAFNOSUPPORT);
	ok("a socket to configure the network", socket(AF_NETLINK, SOCK_RAW, 0),
	   EAFNOSUPPORT);
	ok("a socket that hears every packet", socket(AF_PACKET, SOCK_RAW, 0),
	   EAFNOSUPPORT);
	ok("listens to TCP on a port", bound(SOCK_STREAM, 47999), EACCES);
	ok("a UDP port", bound(SOCK_DGRAM, 47999), 0);
	ok("a UDP port below 1024", bound(SOCK_DGRAM, 999),
	   whoami == HELPER ? 0 : EACCES);
	if (whoami == HELPER)
		ok("connects", syscall(SYS_connect, 0, NULL, 0), NOT_ON_LIST);
}

static void others(void)
{
	struct __user_cap_header_struct head = {
		.version = _LINUX_CAPABILITY_VERSION_3
	};
	struct __user_cap_data_struct caps[2] = { { 1, 1, 1 } };

	/* as fork() would, but the child has to end if there is one */
	long pid = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);

	if (!pid)
		_exit(0);
	ok("starts a process", pid, NOT_ON_LIST);
	ok("a program", syscall(SYS_execve, "/usr/bin/true", NULL, NULL),
	   NOT_ON_LIST);
	ok("looks into another process", ptrace(PTRACE_ATTACH, bystander, 0, 0),
	   NOT_ON_LIST);
	ok("reads its memory",
	   syscall(SYS_process_vm_readv, bystander, 0, 0, 0, 0, 0),
	   NOT_ON_LIST);
	ok("kills it", kill(bystander, SIGKILL), NOT_ON_LIST);
	ok("kills it as if it were a thread",
	   syscall(SYS_tgkill, bystander, bystander, SIGKILL),
	   whoami == HELPER ? NOT_ON_LIST : EPERM);
	ok("takes a descriptor of it", syscall(SYS_pidfd_getfd, 3, 0, 0),
	   NOT_ON_LIST);
	ok("asks for a capability", syscall(SYS_capset, &head, caps),
	   NOT_ON_LIST);
	ok("becomes another user", syscall(SYS_setresuid, 0, 0, 0),
	   NOT_ON_LIST);
	ok("a namespace", unshare(CLONE_NEWUSER), NOT_ON_LIST);
	ok("bpf", syscall(SYS_bpf, 0, NULL, 0), NOT_ON_LIST);
	ok("io_uring", syscall(SYS_io_uring_setup, 1, NULL), NOT_ON_LIST);
	ok("a file in memory", memfd_create("x", 0), NOT_ON_LIST);
	ok("the keys of the kernel", syscall(SYS_keyctl, 0, 0, 0, 0, 0),
	   NOT_ON_LIST);
	ok("shared memory", syscall(SYS_shmget, 1, 4096, 0600 | 01000),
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
	ok("got to the end", status ? -1 : 0, 0);
	ok("the other process is there", kill(bystander, 0), 0);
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
	kill(bystander, SIGKILL);
	unlink("/run/confine-test");
	printf("1..%d\n# Totals: pass:%d fail:%d\n", seen->count,
	       seen->count - seen->failed, seen->failed);
	return !!seen->failed;
}
