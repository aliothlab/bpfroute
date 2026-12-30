// SPDX-License-Identifier: GPL-2.0-or-later
/* The resolvers of a network are only known to netd. A separate program,
 * resolver/, queries it like an app would, and also sends the queries to
 * resolvers from the configuration. It runs as the user of the client, whose
 * traffic is not routed. Its output only consists of addresses, so no untrusted
 * data is parsed here.
 */
#define pr_fmt(...) "names: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/prctl.h>
#include <sys/timerfd.h>
#include "address.h"
#include "child.h"
#include "conf.h"
#include "hosts.h"
#include "load.h"
#include "names.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/loop.h"

/* android_filesystem_config.h: group required to use netd */
#define AID_INET 3003

/* delay after a network change, as a new network does not respond immediately
 */
#define SOON 1
#define RETRY_MIN 2
#define RETRY_MAX 30
#define FRESH 300
/* longer than the timeouts of netd: 5 s for each of several attempts, see
 * resolv_params
 */
#define DEADLINE 60

#define RESOLVE "./resolve"
#define NEW HOSTS_PATH ".new"

static void on_time(struct watch *w, uint32_t events);
/* Timer on CLOCK_BOOTTIME, which includes suspend, as the address of the server
 * may have changed in the meantime. It does not wake the phone.
 */
static struct watch next = { .fd = -1, .ready = on_time };
static struct child child;
static int answer = -1;
static int retry = RETRY_MIN;
static bool again;

/* Outbound that resolves the name of a server or of an encrypted resolver, or
 * NULL if there is none.
 */
static const struct conf_out *resolver_of(const struct conf_out *o)
{
	int i = o->resolver[0] ? conf_find_out(conf, o->resolver) : -1;

	return i >= 0 && (o->host || o->url) ? &conf->outs[i] : NULL;
}

/* Resolvers of an outbound in the format of resolver/. Empty for the resolvers
 * of the network.
 */
static char *resolvers_text(const struct conf_out *o)
{
	const struct endpoint *e;
	char *text = NULL;
	size_t size;
	FILE *f = open_memstream(&text, &size);

	if (!f)
		die("out of memory");
	if (o && o->url)
		fputs(o->url, f);
	for (e = o ? o->dns : NULL; o && e < o->dns + o->ndns; e++)
		fprintf(f, is_v4(&e->ip) ? "%s%s:%u" : "%s[%s]:%u",
			e > o->dns ? " " : "", ip_str(&e->ip), ntohs(e->port));
	if (fclose(f))
		die("out of memory");
	return text;
}

static void in(int seconds)
{
	const struct itimerspec at = { .it_value.tv_sec = seconds };

	if (timerfd_settime(next.fd, 0, &at, NULL))
		die("timerfd: %s", strerror(errno));
}

static void __noreturn helper(int to)
{
	/* arguments for each server: name, current address, resolvers, and
	 * resolvers for the host name of the resolver
	 */
	char now[OUT_MAX][INET6_ADDRSTRLEN] = {};
	char *argv[2 + 4 * OUT_MAX] = { (char *)"resolve" }, **arg = argv;
	const struct conf_out *resolver;
	const gid_t inet = AID_INET;
	sigset_t unblocked;
	struct ip ip;
	int i;

	sigemptyset(&unblocked);
	sigprocmask(SIG_SETMASK, &unblocked, NULL);
	for (i = 0; i < conf->nouts; i++) {
		resolver = resolver_of(&conf->outs[i]);
		if (!resolver || !conf->outs[i].host)
			continue;
		ip = (struct ip){};
		hosts_find(HOSTS_PATH, conf->outs[i].host, &ip);
		snprintf(now[i], sizeof(now[i]), "%s", ip_str(&ip));
		*++arg = conf->outs[i].host;
		*++arg = now[i];
		*++arg = resolvers_text(resolver);
		*++arg = resolvers_text(resolver_of(resolver));
	}
	alarm(DEADLINE);
	prog_release();
	/* changing the user resets PR_SET_PDEATHSIG */
	if (dup2(to, STDOUT_FILENO) < 0 || setgroups(1, &inet) ||
	    setresgid(conf->client_uid, conf->client_uid, conf->client_uid) ||
	    setresuid(conf->client_uid, conf->client_uid, conf->client_uid) ||
	    prctl(PR_SET_PDEATHSIG, SIGKILL))
		die("resolve: %s", strerror(errno));
	execv(RESOLVE, argv);
	die(RESOLVE ": %s", strerror(errno));
}

bool names_reason(const char *said, char reason[REASON_MAX])
{
	const size_t n = strspn(said, "abcdefghijklmnopqrstuvwxyz.-");

	if (!n || n >= REASON_MAX || said[n] != ' ')
		return false;
	memcpy(reason, said, n);
	reason[n] = '\0';
	return true;
}

/* Write the reason of the first failure for the app. */
static void keep_reason(const char *said)
{
	char reason[REASON_MAX];
	int fd;

	if (!said || !names_reason(said, reason)) {
		unlink(REASON_PATH);
		return;
	}
	fd = open(REASON_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0 || dprintf(fd, "%s\n", reason) < 0)
		pr_warn(REASON_PATH ": %s", strerror(errno));
	if (fd >= 0)
		close(fd);
}

/* Called when all names have been resolved, as the file is replaced as a whole.
 */
static bool write_hosts(const char *text, size_t n)
{
	int fd;
	bool ok;

	fd = open(NEW, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	ok = fd >= 0 && write(fd, text, n) == (ssize_t)n;
	if (fd >= 0)
		close(fd);
	if (!ok || rename(NEW, HOSTS_PATH)) {
		pr_warn(HOSTS_PATH ": %s", strerror(errno));
		return false;
	}
	return true;
}

static void answered(struct child *c, int status)
{
	char text[8192];
	const ssize_t n = read(answer, text, sizeof(text) - 1);

	(void)c;
	text[n < 0 ? 0 : n] = '\0';
	/* if it was killed, there is no reason */
	keep_reason(status ? text : NULL);
	if (!status && n > 0 && n < (ssize_t)sizeof(text) - 1 &&
	    write_hosts(text, n)) {
		retry = RETRY_MIN;
		in(FRESH);
	} else {
		in(retry);
		retry = retry * 2 < RETRY_MAX ? retry * 2 : RETRY_MAX;
	}
	close(answer);
	answer = -1;
	if (again)
		in(SOON);
	again = false;
}

static void ask(void)
{
	int fds[2];
	pid_t pid;

	if (child.pid) {
		/* it still uses the previous network and would wait for its
		 * timeout
		 */
		kill(child.pid, SIGKILL);
		again = true;
		return;
	}
	/* the output fits into a pipe and is read after the process has exited
	 */
	if (pipe2(fds, O_CLOEXEC | O_NONBLOCK)) {
		in(RETRY_MAX);
		return;
	}
	child.exited = answered;
	pid = child_fork(&child);
	if (!pid)
		helper(fds[1]);
	close(fds[1]);
	answer = fds[0];
	if (pid < 0) {
		close(answer);
		in(RETRY_MAX);
	}
}

static void on_time(struct watch *w, uint32_t events)
{
	__u64 times;

	(void)events;
	/* no data if the timer was set again in the meantime */
	if (read(w->fd, &times, sizeof(times)) == sizeof(times))
		ask();
}

static bool started;

void names_start(void)
{
	const struct conf_out *o;

	for (o = conf->outs; o < conf->outs + conf->nouts; o++)
		started |= o->host && resolver_of(o);
	unlink(REASON_PATH);
	if (!started)
		return;
	next.fd = timerfd_create(CLOCK_BOOTTIME, TFD_CLOEXEC | TFD_NONBLOCK);
	if (next.fd < 0 || !watch_set(&next, EPOLLIN))
		die("timerfd: %s", strerror(errno));
	ask();
}

void names_ask(void)
{
	if (!started)
		return;
	retry = RETRY_MIN;
	in(SOON);
}
