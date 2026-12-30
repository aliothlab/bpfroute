// SPDX-License-Identifier: GPL-2.0-or-later
/* DNS queries over TCP. Each connection is served by a child process, which can
 * only forward messages between the client and one resolver, and report the
 * responses to its parent.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "dns: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include "answers.h"
#include "child.h"
#include "conf.h"
#include "domain.h"
#include "message.h"
#include "records.h"
#include "stats.h"
#include "upstream.h"
#include "worker.h"
#include "bpf/stats.h"
#include "lib/compiler.h"
#include "lib/container_of.h"
#include "lib/log.h"
#include "lib/loop.h"

/* Half of the connections are reserved for this host. */
#define MAX_WORKERS 32
#define LAN_WORKERS (MAX_WORKERS / 2)
#define TCP_DEADLINE 15

/* A child process serving a connection. It reports each response through src
 * before forwarding it.
 */
struct worker {
	struct child child;
	struct watch src;
	struct asker asker;
};

/* descriptors of the child process */
enum { CLIENT_FD = 3, PARENT_FD, RELAY_FD, NEXT_FD };

static struct worker workers[MAX_WORKERS];
static void (*release)(void);
static __u8 msg[2 + 65535];

static bool read_all(int fd, __u8 *buf, size_t n)
{
	ssize_t got;

	for (; n; n -= got, buf += got) {
		got = read(fd, buf, n);
		if (got <= 0)
			return false;
	}
	return true;
}

static bool write_all(int fd, const __u8 *buf, size_t n)
{
	ssize_t put;

	for (; n; n -= put, buf += put) {
		put = write(fd, buf, n);
		if (put <= 0)
			return false;
	}
	return true;
}

/* Read a message with a length prefix. Returns 0 at the end of the stream. */
static size_t read_message(int fd)
{
	size_t n;

	if (!read_all(fd, msg, 2))
		return 0;
	n = msg[0] << 8 | msg[1];
	return read_all(fd, msg + 2, n) ? n : 0;
}

static bool write_message(int fd, size_t n)
{
	msg[0] = n >> 8;
	msg[1] = n;
	return write_all(fd, msg, n + 2);
}

#if defined(__x86_64__)
#define NATIVE AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define NATIVE AUDIT_ARCH_AARCH64
#else
#error "no system call filter for this architecture"
#endif

/* system calls allowed in the child */
static const int calls[] = { SYS_read, SYS_write, SYS_exit_group,
			     SYS_clock_gettime };

static bool confine(void)
{
	size_t n = ARRAY_SIZE(calls), i;
	struct sock_filter f[ARRAY_SIZE(calls) + 6] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NATIVE, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
	};
	struct sock_fprog prog = { ARRAY_SIZE(f), f };

	for (i = 0; i < n; i++)
		f[4 + i] = (struct sock_filter)BPF_JUMP(
			BPF_JMP | BPF_JEQ | BPF_K, calls[i], n - i, 0);
	f[4 + n] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
						SECCOMP_RET_ERRNO | EPERM);
	f[5 + n] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
						SECCOMP_RET_ALLOW);
	return !prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

static void tell_outcome(const struct outcome *o)
{
	if (write(PARENT_FD, o, sizeof(*o)) != sizeof(*o))
		_exit(1);
}

/* Report a response and wait until the parent has recorded it. */
static bool tell_answer(__u8 out, size_t n)
{
	struct answer a;
	char done;

	if (!answer_read(msg + 2, n, out, false, &a))
		return true;
	return write(PARENT_FD, &a, sizeof(a)) == sizeof(a) &&
	       read(PARENT_FD, &done, 1) == 1;
}

static void set_timeouts(int fd)
{
	struct timeval tv = { .tv_sec = UPSTREAM_TIMEOUT };

	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

/* Keep only the client socket and the socket to the parent, and release all
 * other mappings and descriptors before processing any input.
 */
static bool leave_parent(int client, int parent)
{
	struct __user_cap_header_struct hdr = { _LINUX_CAPABILITY_VERSION_3,
						0 };
	struct __user_cap_data_struct caps[2] = {
		{ .effective = relay_caps(), .permitted = relay_caps() }
	};
	sigset_t unblocked;
	int needs;

	sigemptyset(&unblocked);
	sigprocmask(SIG_SETMASK, &unblocked, NULL);
	alarm(TCP_DEADLINE);
	prctl(PR_SET_PDEATHSIG, SIGKILL);
	client = fcntl(client, F_DUPFD, 8);
	parent = fcntl(parent, F_DUPFD, 8);
	needs = fcntl(relay_needs(-1), F_DUPFD, 8);
	release();
	if (dup2(client, CLIENT_FD) < 0 || dup2(parent, PARENT_FD) < 0 ||
	    dup2(needs, RELAY_FD) < 0 ||
	    syscall(SYS_close_range, NEXT_FD, ~0U, 0) ||
	    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
	    syscall(SYS_capset, &hdr, caps))
		return false;
	relay_needs(RELAY_FD);
	set_timeouts(CLIENT_FD);
	return true;
}

/* Connect to the resolver of the outbound for the first query, then restrict
 * the process to reading and writing. Returns false if no resolver is
 * reachable.
 */
static bool settle(__u8 out, const struct asker *asker, int *up,
		   struct outcome *o)
{
	if (out != OUT_REJECT) {
		*up = upstream_connect(out, asker, o, tell_outcome);
		if (*up < 0)
			return false;
		set_timeouts(*up);
	}
	close(RELAY_FD);
	return confine();
}

/* Forward a message of n bytes and return the length of the response, 0 on
 * failure.
 */
static size_t ask_resolver(int up, size_t n, struct outcome *o)
{
	errno = 0;
	n = write_message(up, n) ? read_message(up) : 0;
	/* the resolver closed the connection without a response */
	o->error = n		   ? 0 :
		   errno == EAGAIN ? ETIMEDOUT :
		   errno	   ? errno :
				     ECONNRESET;
	if (!n)
		stats_count(o->error == ETIMEDOUT ? STAT_RELAY_TIMEOUT :
						    STAT_RELAY_FAILED);
	tell_outcome(o);
	return n;
}

/* Serve one TCP connection. */
static void serve(int client, int parent, const struct asker *asker)
{
	char name[DNS_NAME];
	struct outcome o;
	__u8 out, first;
	size_t n, end;
	int up = -1;

	if (!leave_parent(client, parent))
		_exit(1);

	for (first = OUT_LOCAL;; first = out) {
		n = read_message(CLIENT_FD);
		end = message_question(msg + 2, n, name);
		if (!end)
			break;
		out = conf_route(conf,
				 asker->query.bits | domain_bits(conf, name));
		if (!upstream_any(out))
			out = OUT_REJECT;
		if (first == OUT_LOCAL ? !settle(out, asker, &up, &o) :
					 out != first)
			break;
		n = out == OUT_REJECT ? message_refuse(msg + 2, end) :
					ask_resolver(up, n, &o);
		if (!n || !tell_answer(out, n))
			break;
		relay_prepare(msg + 2, n);
		if (!write_message(CLIENT_FD, n))
			break;
	}
	_exit(0);
}

/* Read a report of the child. Returns false if there is none. */
static bool hear(struct worker *w)
{
	union {
		struct outcome outcome;
		struct answer answer;
	} told;
	struct answer *a = &told.answer;
	struct ip client;
	ssize_t n = read(w->src.fd, &told, sizeof(told));

	if (n < 0 && errno == EAGAIN)
		return false;
	if (n == sizeof(told.outcome) && upstream_told(&told.outcome))
		return true;
	if (n != sizeof(*a) || a->n < 0 || a->n > ANSWER_IPS) {
		watch_close(&w->src);
		return true;
	}
	a->name[sizeof(a->name) - 1] = '\0';
	memcpy(&client, &w->asker.client.sin6_addr, sizeof(client));
	answer_record(&client, &w->asker.query, a);
	if (write(w->src.fd, "", 1) != 1)
		watch_close(&w->src);
	return true;
}

static void on_told(struct watch *src, uint32_t events)
{
	(void)events;
	hear(container_of(src, struct worker, src));
}

static void on_worker_exited(struct child *c, int status)
{
	struct worker *w = container_of(c, struct worker, child);
	char text[CHILD_STATUS];

	if (WIFSIGNALED(status)) {
		stats_count(WTERMSIG(status) == SIGALRM ? STAT_RELAY_TIMEOUT :
							  STAT_RELAY_FAILED);
		pr_ratelimited(LOG_WARNING, "TCP worker %s",
			       child_status_str(status, text));
	}
	/* read the remaining reports before handling the end of the stream */
	while (w->src.fd >= 0 && hear(w))
		;
}

void worker_start(int client, const struct asker *asker)
{
	struct worker *w = NULL;
	int i, pair[2], lan = 0;
	pid_t pid;

	for (i = 0; i < MAX_WORKERS; i++) {
		if (!workers[i].child.pid)
			w = &workers[i];
		else
			lan += from_device(&workers[i].asker.query);
	}
	if (!w || (from_device(&asker->query) && lan >= LAN_WORKERS)) {
		stats_count(STAT_RELAY_BUSY);
		return;
	}
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) {
		stats_count(STAT_RELAY_FAILED);
		return;
	}
	w->asker = *asker;
	w->child.exited = on_worker_exited;
	pid = child_fork(&w->child);
	if (!pid)
		serve(client, pair[1], asker);
	close(pair[1]);
	if (pid < 0) {
		pr_ratelimited(LOG_WARNING, "failed to fork TCP worker: %s",
			       strerror(errno));
		stats_count(STAT_RELAY_FAILED);
		close(pair[0]);
		return;
	}
	w->src = (struct watch){ .fd = pair[0], .ready = on_told };
	fcntl(pair[0], F_SETFL, O_NONBLOCK);
	if (!watch_set(&w->src, EPOLLIN))
		watch_close(&w->src);
}

void workers_init(void (*fn)(void))
{
	int i;

	release = fn;
	for (i = 0; i < MAX_WORKERS; i++)
		workers[i].src.fd = -1;
}
