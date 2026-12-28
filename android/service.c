// SPDX-License-Identifier: GPL-2.0-or-later
/* Android starts its services from files that only the maker of the system writes,
 * and has no journal for others. This takes the place of both. It reads nothing
 * from outside and holds nothing of the kernel's, so there is little that can end
 * it; if something does, the daemon ends as well and the programs stay.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "service: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include "child.h"
#include "conf.h"
#include "load.h"
#include "parse.h"
#include "service.h"
#include "lib/log.h"
#include "lib/loop.h"

#define LOCK RUN_DIR "/lock"
#define LOG_OLD LOG_FILE ".old"
#define LOG_MOST (1 << 20)

static const char *config;
static int log_file = -1;
static off_t log_size;
static struct child guard;
static bool start(struct supervised *s);
static struct supervised daemon_ = { .name = "daemon",
				     .start = start,
				     .again = 1,
				     .early = 30 };

/* This program once more, as another part of the service. */
static pid_t run_self(struct child *c, char *const argv[])
{
	pid_t pid = child_fork(c);
	sigset_t unblocked;

	if (pid)
		return pid;
	sigemptyset(&unblocked);
	sigprocmask(SIG_SETMASK, &unblocked, NULL);
	execv("/proc/self/exe", argv);
	die("/proc/self/exe: %s", strerror(errno));
}

static bool start(struct supervised *s)
{
	char pid[16];
	char *argv[] = { "bpfroute", "daemon", (char *)config, pid, NULL };

	snprintf(pid, sizeof(pid), "%d", guard.pid);
	return run_self(&s->child, argv) > 0;
}

static void guard_exited(struct child *c, int status)
{
	(void)c;
	if (WIFEXITED(status))
		pr_warn("guard: exited with status %d", WEXITSTATUS(status));
}

/* Until there is a configuration that can be loaded the apps are kept from the
 * network. This returns once they are, or if that is not possible.
 */
static void guard_start(void)
{
	char fd[16], done;
	char *argv[] = { "bpfroute", "guard", fd, NULL };
	int fds[2];

	if (prog_attached() || !conf_not_ready_reject(config))
		return;
	if (pipe(fds))
		die("pipe: %s", strerror(errno));
	fcntl(fds[0], F_SETFD, FD_CLOEXEC);
	snprintf(fd, sizeof(fd), "%d", fds[1]);
	guard.exited = guard_exited;
	if (run_self(&guard, argv) < 0)
		die("fork: %s", strerror(errno));
	close(fds[1]);
	if (read(fds[0], &done, 1) == 1)
		pr_info("rejecting new connections of apps until startup is finished");
	close(fds[0]);
}

static void end(struct child *c)
{
	if (!c->pid)
		return;
	kill(c->pid, SIGKILL);
	waitpid(c->pid, NULL, 0);
}

static void on_signal(struct watch *w, uint32_t events)
{
	struct signalfd_siginfo si;

	(void)events;
	if (read(w->fd, &si, sizeof(si)) != sizeof(si))
		return;
	switch (si.ssi_signo) {
	case SIGCHLD:
		children_reap();
		break;
	case SIGHUP:
		pr_info("received SIGHUP, reloading, programs still attached");
		supervise_again(&daemon_);
		break;
	default:
		pr_info("shutting down");
		end(&guard);
		end(&daemon_.child);
		prog_unload();
		exit(0);
	}
}

static void watch_signals(void)
{
	static struct watch signals = { .ready = on_signal };
	sigset_t mask;

	sigemptyset(&mask);
	sigaddset(&mask, SIGTERM);
	sigaddset(&mask, SIGINT);
	sigaddset(&mask, SIGHUP);
	sigaddset(&mask, SIGCHLD);
	sigprocmask(SIG_BLOCK, &mask, NULL);
	signal(SIGPIPE, SIG_IGN);
	signals.fd = signalfd(-1, &mask, SFD_CLOEXEC);
	if (signals.fd < 0 || !watch_set(&signals, EPOLLIN))
		die("signalfd: %s", strerror(errno));
}

static void log_open(void)
{
	log_file =
		open(LOG_FILE, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (log_file < 0)
		die(LOG_FILE ": %s", strerror(errno));
	log_size = 0;
}

/* Whole lines come, each by one write: every process here says them so. */
static void on_lines(struct watch *w, uint32_t events)
{
	char lines[4096], when[32], *line, *next;
	ssize_t n = read(w->fd, lines, sizeof(lines) - 1);
	struct tm tm;
	time_t now;

	(void)events;
	if (n <= 0)
		return;
	lines[n] = '\0';
	time(&now);
	localtime_r(&now, &tm);
	strftime(when, sizeof(when), "%m-%d %H:%M:%S", &tm);
	for (line = lines; *line; line = next) {
		next = strchrnul(line, '\n');
		n = dprintf(log_file, "%s %.*s\n", when, (int)(next - line),
			    line);
		log_size += n > 0 ? n : 0;
		next += *next == '\n';
	}
	if (log_size < LOG_MOST)
		return;
	rename(LOG_FILE, LOG_OLD);
	close(log_file);
	log_open();
}

/* From here on all that is said, by this process and by those that it starts,
 * comes here. Nobody waits for room there.
 */
static void keep_log(void)
{
	static struct watch lines = { .ready = on_lines };
	int fds[2], none;

	rename(LOG_FILE, LOG_OLD);
	log_open();
	none = open("/dev/null", O_RDWR | O_CLOEXEC);
	if (none < 0 || pipe2(fds, O_CLOEXEC | O_NONBLOCK) ||
	    dup2(none, STDIN_FILENO) < 0 || dup2(none, STDOUT_FILENO) < 0 ||
	    dup2(fds[1], STDERR_FILENO) < 0)
		die("log: %s", strerror(errno));
	close(none);
	close(fds[1]);
	lines.fd = fds[0];
	if (!watch_set(&lines, EPOLLIN))
		die("log: %s", strerror(errno));
}

static struct flock whole(short type)
{
	return (struct flock){ .l_type = type, .l_whence = SEEK_SET };
}

static int lock_open(void)
{
	int fd = open(LOCK, O_RDWR | O_CREAT | O_CLOEXEC, 0600);

	if (fd < 0)
		die(LOCK ": %s", strerror(errno));
	return fd;
}

pid_t service_pid(void)
{
	struct flock lock = whole(F_WRLCK);
	int fd;

	if (access(LOCK, F_OK))
		return 0;
	fd = lock_open();
	if (fcntl(fd, F_GETLK, &lock))
		die(LOCK ": %s", strerror(errno));
	close(fd);
	return lock.l_type == F_UNLCK ? 0 : lock.l_pid;
}

bool service_stop(void)
{
	struct flock lock = whole(F_WRLCK);
	pid_t pid = service_pid();
	int fd;

	if (!pid)
		return false;
	fd = lock_open();
	if (kill(pid, SIGTERM) || fcntl(fd, F_SETLKW, &lock))
		die("process %d: %s", pid, strerror(errno));
	close(fd);
	return true;
}

/* What the kernel ends when there is no memory left are others, as with the
 * services of the system itself.
 */
static void stay(void)
{
	int fd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);

	if (fd < 0 || write(fd, "-1000", 5) != 5)
		pr_debug("oom_score_adj: %s", strerror(errno));
	if (fd >= 0)
		close(fd);
}

void service_run(const char *path, bool background)
{
	struct flock lock = whole(F_WRLCK);

	config = path;
	if (service_pid())
		die("already running, process %d", service_pid());
	if (background) {
		switch (fork()) {
		case -1:
			die("fork: %s", strerror(errno));
		case 0:
			setsid();
			break;
		default:
			return;
		}
	}
	if (fcntl(lock_open(), F_SETLK, &lock))
		die("already running, process %d", service_pid());
	log_set_level(LOG_INFO);
	loop_init();
	if (background)
		keep_log();
	stay();
	watch_signals();
	guard_start();
	supervise(&daemon_);
	loop_run();
}
