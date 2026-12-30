// SPDX-License-Identifier: GPL-2.0-or-later
/* This starts the daemon, starts it again if it ends, and has its lines in a
 * file, since Android has no journal for others. It reads nothing from outside
 * and holds nothing of the kernel's, so there is little in it that can fail.
 *
 * But a phone ends processes that it does not know, and nothing refuses that:
 * what would, a program at security_task_kill(), needs CONFIG_FUNCTION_TRACER
 * on arm64, which the kernels of phones do not have. So init has this as a
 * service of its own, see module/initrc, and starts it again. A daemon that
 * still runs is taken over then, and goes on meanwhile. If init gives that up,
 * which it does for good when it does not find the program or something else
 * has told it to stop, the daemon asks for it. Only bpfroute stop ends both.
 */
#define pr_fmt(...) "service: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/pidfd.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/wait.h>
#include "child.h"
#include "endings.h"
#include "load.h"
#include "note.h"
#include "parse.h"
#include "replace.h"
#include "service.h"
#include "shown.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/loop.h"

/* held by the service, the guard and the daemon for as long as they run */
#define LOCK RUN_DIR "/lock"
#define GUARD_LOCK RUN_DIR "/guard"
#define DAEMON_LOCK RUN_DIR "/daemon"
/* by the daemon, once its configuration is in use */
#define READY_LOCK RUN_DIR "/ready"
/* a word, or it is not there and this is to run */
#define WANTED CONF_DIR "/wanted"
/* since when init did not know the service: the start of the phone, by its
 * number. module/customize.sh writes it for the first module.
 */
#define UNKNOWN RUN_DIR "/unknown"
/* module/service.sh has found it so */
#define CORRUPT RUN_DIR "/corrupt"
#define BOOT_ID "/proc/sys/kernel/random/boot_id"
/* seconds that a new configuration may take, with the check of the kernel's */
#define READY_WITHIN 30
#define LOG_MOST (1024 * 1024)
/* The lines come by this and not by a pipe, which would end with who reads it.
 */
#define LINES RUN_DIR "/lines"
/* what module/initrc calls it */
#define INIT_NAME "bpfroute"
/* The groups of processes that Android makes, for adbd and for each app, are
 * ended as a whole: libprocessgroup. This one is not. The other is there on
 * phones that have the memory of apps in groups of their own.
 */
#define NO_GROUP "/sys/fs/cgroup/cgroup.procs"
#define NO_MEMORY_GROUP "/dev/memcg/cgroup.procs"

static const char *config;
static int log_file = -1;
static off_t log_size;
static bool foreground;
static struct child guard;
static bool start(struct supervised *s);
static void ended(struct supervised *s);
static struct supervised daemon_ = { .name = "daemon",
				     .start = start,
				     .ended = ended,
				     .again = 1,
				     .early = 30 };

/* A daemon that was there before this process. It is not a child of it. */
static void on_daemon_ended(struct watch *w, uint32_t events);
static struct watch adopted = { .fd = -1, .ready = on_daemon_ended };
static pid_t adopt;

/* This program once more, as another part of the service. */
static pid_t run_self(struct child *c, const char *const argv[])
{
	pid_t pid = child_fork(c);
	sigset_t unblocked;

	if (pid)
		return pid;
	sigemptyset(&unblocked);
	sigprocmask(SIG_SETMASK, &unblocked, NULL);
	/* init ends the group of processes of what it starts, with it */
	if (!foreground)
		setsid();
	execv("/proc/self/exe", (char *const *)argv);
	die("/proc/self/exe: %s", strerror(errno));
}

static bool start(struct supervised *s)
{
	char pid[16];
	const char *const argv[] = { "bpfroute",
				     foreground ? "daemon-run" : "daemon",
				     config, pid, NULL };

	if (adopt) {
		s->child.pid = adopt;
		adopt = 0;
		return true;
	}
	snprintf(pid, sizeof(pid), "%d", guard.pid);
	return run_self(&s->child, argv) > 0;
}

static void ended(struct supervised *s)
{
	(void)s;
	if (!foreground)
		shown_set(SHOWN_STARTING);
}

static void on_daemon_ended(struct watch *w, uint32_t events)
{
	(void)events;
	watch_close(w);
	/* what it ended with only its parent is told */
	if (!daemon_.restarts)
		pr_warn("daemon: exited, restarting");
	daemon_.restarts = true;
	daemon_.child.pid = 0;
	daemon_.child.exited(&daemon_.child, 0);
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
	const char *const argv[] = { "bpfroute",
				     foreground ? "guard-run" : "guard", fd,
				     NULL };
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
	if (c == &daemon_.child && adopted.fd >= 0)
		poll(&(struct pollfd){ adopted.fd, POLLIN, 0 }, 1, -1);
	else
		waitpid(c->pid, NULL, 0);
}

static void read_line(const char *path, char *line, size_t size)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n = fd < 0 ? 0 : read(fd, line, size - 1);

	if (fd >= 0)
		close(fd);
	line[n < 0 ? 0 : n] = '\0';
	line[strcspn(line, "\n")] = '\0';
}

static void on_signal(struct watch *w, uint32_t events)
{
	struct signalfd_siginfo si;
	char by[32] = "?";
	char path[32];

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
		snprintf(path, sizeof(path), "/proc/%u/comm", si.ssi_pid);
		read_line(path, by, sizeof(by));
		pr_info("shutting down, SIG%s of process %u (%s), user %u",
			sigabbrev_np(si.ssi_signo), si.ssi_pid, by, si.ssi_uid);
		end(&guard);
		/* else whoever stops it does the rest, or it is to go on */
		if (foreground) {
			end(&daemon_.child);
			prog_unload();
		}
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
		open(LOG_FILE, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
	if (log_file < 0)
		die(LOG_FILE ": %s", strerror(errno));
	log_size = lseek(log_file, 0, SEEK_END);
}

/* Whole lines come, each by one write: every process here says them so. */
static void on_lines(struct watch *w, uint32_t events)
{
	char lines[4096], when[NOTE_WHEN], *line, *next;
	ssize_t n = read(w->fd, lines, sizeof(lines) - 1);

	(void)events;
	if (n <= 0)
		return;
	lines[n] = '\0';
	note_when(when);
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
	int none = open("/dev/null", O_RDWR | O_CLOEXEC);

	log_open();
	if (mkfifo(LINES, 0600) && errno != EEXIST)
		die(LINES ": %s", strerror(errno));
	/* for both, so that it is never without a writer */
	lines.fd = open(LINES, O_RDWR | O_CLOEXEC | O_NONBLOCK);
	if (none < 0 || lines.fd < 0 || dup2(none, STDIN_FILENO) < 0 ||
	    dup2(none, STDOUT_FILENO) < 0 || dup2(lines.fd, STDERR_FILENO) < 0)
		die("log: %s", strerror(errno));
	close(none);
	if (!watch_set(&lines, EPOLLIN))
		die("log: %s", strerror(errno));
}

static struct flock whole(short type)
{
	return (struct flock){ .l_type = type, .l_whence = SEEK_SET };
}

static int lock_open(const char *path)
{
	int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);

	if (fd < 0)
		die("%s: %s", path, strerror(errno));
	return fd;
}

/* Not for one's own: that would be let go by this. */
static pid_t holder(const char *path)
{
	struct flock lock = whole(F_WRLCK);
	int fd;

	if (access(path, F_OK))
		return 0;
	fd = lock_open(path);
	if (fcntl(fd, F_GETLK, &lock))
		die("%s: %s", path, strerror(errno));
	close(fd);
	return lock.l_type == F_UNLCK ? 0 : lock.l_pid;
}

static bool take(const char *path)
{
	struct flock lock = whole(F_WRLCK);

	return !fcntl(lock_open(path), F_SETLK, &lock);
}

/* Returns once it has ended. */
static void end_holder(const char *path, pid_t pid, int sig)
{
	struct flock lock = whole(F_WRLCK);
	int fd = lock_open(path);

	if ((kill(pid, sig) && errno != ESRCH) || fcntl(fd, F_SETLKW, &lock))
		die("process %d: %s", pid, strerror(errno));
	close(fd);
}

pid_t service_pid(void)
{
	return holder(LOCK);
}

bool service_stop(void)
{
	static const char *const parts[] = { GUARD_LOCK, DAEMON_LOCK };
	pid_t pid = service_pid();
	bool ran = pid;
	size_t i;

	/* first, or init starts it once more */
	__system_property_set("ctl.stop", INIT_NAME);
	pid = service_pid();
	if (pid)
		end_holder(LOCK, pid, SIGTERM);
	/* one that has not taken its lock yet ends when it has */
	for (i = 0; i < ARRAY_SIZE(parts); i++) {
		pid = holder(parts[i]);
		if (pid)
			end_holder(parts[i], pid, SIGKILL);
		ran = ran || pid;
	}
	ran = ran || prog_there();
	/* or a part of it, of one that had just begun */
	if (!access(PIN_DIR, F_OK))
		prog_unload();
	if (ran)
		note("stopped, all apps connect directly");
	shown_set(SHOWN_OFF);
	return ran;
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

/* Whoever started this may end, with all that is in its group. */
static void leave_group(const char *none)
{
	int fd = open(none, O_WRONLY | O_CLOEXEC);

	if (fd < 0 || write(fd, "0", 1) != 1)
		pr_warn("%s: %s, may be killed together with its parent process", none,
			strerror(errno));
	if (fd >= 0)
		close(fd);
}

/* The daemon of the one before, if that was ended by something else. */
static bool take_over(void)
{
	adopt = holder(DAEMON_LOCK);
	if (!adopt)
		return false;
	adopted.fd = pidfd_open(adopt, 0);
	if (adopted.fd < 0) {
		adopt = 0;
		return false;
	}
	if (!watch_set(&adopted, EPOLLIN))
		die("process %d: %s", adopt, strerror(errno));
	return true;
}

/* Whether a process runs the same file as this one. An update puts others in
 * the place of the module's files, those that run keep theirs.
 */
static bool same_program(pid_t pid)
{
	struct stat own, its;
	char path[32];

	snprintf(path, sizeof(path), "/proc/%d/exe", pid);
	return !stat("/proc/self/exe", &own) && !stat(path, &its) &&
	       own.st_dev == its.st_dev && own.st_ino == its.st_ino;
}

void service_run(const char *path, bool background)
{
	bool again, old;

	/* Another command has stopped it after this was asked for. Init would
	 * start it again if it only ended.
	 */
	if (background && service_wanted() == WANT_OFF) {
		note("stopped before startup was complete");
		__system_property_set("ctl.stop", INIT_NAME);
		exit(0);
	}
	config = path;
	foreground = !background;
	loop_init();
	/* who finds the lock taken may tell this to end, which has to be heard
	 */
	watch_signals();
	if (!take(LOCK))
		die("already running, process %d", service_pid());
	log_set_level(LOG_INFO);
	again = prog_attached();
	if (background) {
		keep_log();
		leave_group(NO_GROUP);
		if (!access(NO_MEMORY_GROUP, F_OK))
			leave_group(NO_MEMORY_GROUP);
	}
	stay();
	old = take_over() && !same_program(adopt);
	if (old) {
		pr_info("updated, replacing the daemon, programs still attached");
		prog_count_again();
	} else if (again) {
		pr_warn("killed by another program, continuing as process %d",
			getpid());
	}
	if (again)
		endings_note(ENDING_SERVICE);
	if (background && !adopt)
		shown_set(SHOWN_STARTING);
	if (!adopt)
		guard_start();
	supervise(&daemon_);
	if (old)
		supervise_again(&daemon_);
	loop_run();
}

static void write_line(const char *path, const char *line)
{
	char text[64];
	int n = snprintf(text, sizeof(text), "%s\n", line);

	replace_write(path, text, n);
	replace_done(path);
}

static const char *const wanted_words[] = { "on", "hold", "off" };

enum wanted service_wanted(void)
{
	char word[8];

	read_line(WANTED, word, sizeof(word));
	return !strcmp(word, wanted_words[WANT_HOLD]) ? WANT_HOLD :
	       !strcmp(word, wanted_words[WANT_OFF])  ? WANT_OFF :
							WANT_ON;
}

void service_want(enum wanted what)
{
	if (what != service_wanted())
		write_line(WANTED, wanted_words[what]);
}

void service_unwant(void)
{
	unlink(WANTED);
}

static bool unknown_to_init(void)
{
	char now[40], since[40];

	read_line(BOOT_ID, now, sizeof(now));
	read_line(UNKNOWN, since, sizeof(since));
	return !strcmp(now, since);
}

/* the marks that KernelSU has for a module: defs.rs */
#define MARK_UPDATE MODULE_DIR "/update"
#define MARK_DISABLE MODULE_DIR "/disable"
#define MARK_REMOVE MODULE_DIR "/remove"

bool service_down(void)
{
	return !service_pid() &&
	       (unknown_to_init() || !access(MARK_DISABLE, F_OK));
}

enum module_state service_module(void)
{
	if (!access(MARK_REMOVE, F_OK))
		return MODULE_REMOVED;
	if (!access(MARK_DISABLE, F_OK))
		return MODULE_DISABLED;
	if (!access(CORRUPT, F_OK))
		return MODULE_CORRUPT;
	if (!access(MARK_UPDATE, F_OK) || (!service_pid() && unknown_to_init()))
		return MODULE_RESTART;
	return MODULE_OK;
}

/* Whether another process than this one is what this file is held by, within
 * READY_WITHIN and as long as nobody stops it.
 */
static bool wait_holder(const char *path, pid_t but)
{
	const struct timespec pause = { .tv_nsec = 50000000 };
	pid_t pid;
	int i;

	for (i = 0; i < READY_WITHIN * 20 && service_wanted() != WANT_OFF;
	     i++) {
		pid = holder(path);
		if (pid && pid != but)
			return true;
		nanosleep(&pause, NULL);
	}
	return false;
}

/* Init answers whether it does so. Then it goes on trying, however long that
 * takes.
 */
static bool ask_init(const char *what, pid_t but)
{
	char boot[40];

	if (!__system_property_set(what, INIT_NAME)) {
		unlink(UNKNOWN);
		return wait_holder(LOCK, but);
	}
	read_line(BOOT_ID, boot, sizeof(boot));
	write_line(UNKNOWN, boot);
	note("init does not know the service");
	die("init does not know the service: reboot the phone, and check that KernelSU was not installed with --no-custom-rc");
}

bool service_start(void)
{
	if (service_pid())
		die("already running, process %d", service_pid());
	return ask_init("ctl.start", 0);
}

bool service_renew(void)
{
	pid_t pid = service_pid();

	return !pid || ask_init("ctl.restart", pid);
}

/* ---- in the daemon ---- */

#define LOOK_AFTER 3000 /* ms: init needs one second */

static void on_service_ended(struct watch *w, uint32_t events);
static void look_for_service(struct timer *t);
static struct watch the_service = { .fd = -1, .ready = on_service_ended };
static struct timers look_clock = { .ms = LOOK_AFTER,
				    .fire = look_for_service };
static struct timer look_timer;

static void on_service_ended(struct watch *w, uint32_t events)
{
	(void)events;
	watch_close(w);
	timer_set(&look_clock, &look_timer);
}

static void look_for_service(struct timer *t)
{
	static bool said;
	const pid_t pid = service_pid();

	if (pid) {
		said = false;
		the_service.fd = pidfd_open(pid, 0);
		if (the_service.fd >= 0 && watch_set(&the_service, EPOLLIN))
			return;
	} else if (service_wanted() != WANT_OFF) {
		if (!said)
			pr_warn("process is missing, asking init to start it");
		said = true;
		__system_property_set("ctl.start", INIT_NAME);
	}
	timer_set(&look_clock, t);
}

void service_look_after(void)
{
	timers_add(&look_clock);
	look_for_service(&look_timer);
}

void service_reload(void)
{
	pid_t pid = service_pid();

	if (pid && kill(pid, SIGHUP))
		die("process %d: %s", pid, strerror(errno));
}

void service_is_ready(void)
{
	if (!take(READY_LOCK))
		die(READY_LOCK ": %s", strerror(errno));
}

bool service_ready(void)
{
	return holder(READY_LOCK);
}

bool service_wait(void)
{
	return wait_holder(READY_LOCK, 0);
}

bool service_exchange(void)
{
	pid_t before = holder(DAEMON_LOCK);

	service_reload();
	return wait_holder(READY_LOCK, before);
}

static void part(const char *lock, bool background)
{
	if (!take(lock))
		die("already running, process %d", holder(lock));
	/* who stops it looks for this after that is written */
	if (background && service_wanted() == WANT_OFF)
		exit(0);
}

void service_guard(bool background)
{
	part(GUARD_LOCK, background);
}

void service_daemon(bool background)
{
	part(DAEMON_LOCK, background);
}
