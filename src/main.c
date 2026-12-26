// SPDX-License-Identifier: GPL-2.0-only
/* The daemon from start to stop: the order in which things are done, its
 * children, its signals. The commands that need no daemon are in show.c.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <systemd/sd-daemon.h>
#include "load.h"
#include "net.h"

#define USAGE                                                             \
	"usage: bpfroute [run [CONFIG] | check [CONFIG] | stat | flush |" \
	" unload | route ADDRESS|NAME|URL...]"

struct conf conf;
static pid_t watcher;
static time_t watching;
static time_t watch_again;

/* What it says when it starts is said here in other words; once it runs, this
 * program says itself what a failure means.
 */
static int libbpf_print(enum libbpf_print_level level, const char *fmt,
			va_list ap)
{
	if (level == LIBBPF_WARN)
		log_text(starting ? LOG_WARNING : LOG_DEBUG, fmt, ap);
	return 0;
}

static void on_monitor_exited(int status)
{
	bool again = now() - watching >= 10;
	const char *then = again ? "restarting in 5s" : "not restarting";
	int level = again ? LOG_WARNING : LOG_ERR;

	dns_notes(-1);
	watcher = 0;
	if (again)
		watch_again = now() + 5;
	if (WIFSIGNALED(status))
		log_line(level, "monitor: terminated by signal SIG%s, %s",
			 sigabbrev_np(WTERMSIG(status)), then);
	else
		log_line(level, "monitor: exited with exit status %d, %s",
			 WEXITSTATUS(status), then);
}

static void on_signal(struct source *src)
{
	struct signalfd_siginfo si;
	int status;

	if (read(src->fd, &si, sizeof(si)) != sizeof(si))
		return;
	if (si.ssi_signo != SIGCHLD) {
		pr_info("received SIG%s, shutting down, programs still attached",
			sigabbrev_np(si.ssi_signo));
		exit(0);
	}
	for (;;) {
		pid_t pid = waitpid(-1, &status, WNOHANG);

		if (pid <= 0)
			break;
		if (pid == watcher)
			on_monitor_exited(status);
		else
			dns_child_exited(pid, status);
	}
}

/* One at a time, for as long as the process lives. */
static void take_lock(void)
{
	int fd;

	if ((mkdir(PIN_DIR, 0700) && errno != EEXIST) ||
	    (mkdir(LINK_DIR, 0700) && errno != EEXIST))
		die(PIN_DIR ": %s", strerror(errno));
	fd = open(PIN_DIR, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0 || flock(fd, LOCK_EX | LOCK_NB))
		die(PIN_DIR ": %s", fd < 0 ? strerror(errno) : "in use");
}

static void watch_signals(void)
{
	static struct source signals = { on_signal, -1 };
	sigset_t mask;

	sigemptyset(&mask);
	sigaddset(&mask, SIGTERM);
	sigaddset(&mask, SIGINT);
	sigaddset(&mask, SIGCHLD);
	sigprocmask(SIG_BLOCK, &mask, NULL);
	signal(SIGPIPE, SIG_IGN);
	signals.fd = signalfd(-1, &mask, SFD_CLOEXEC);
	if (signals.fd < 0)
		die("signalfd: %s", strerror(errno));
	loop_add(&signals);
}

static void run_monitor(const char *config)
{
	if (!watch_again || now() < watch_again)
		return;
	watch_again = 0;
	watcher = monitor_start(config, bpf_map__fd(skel->maps.flow_events),
				prog_release);
	if (watching)
		prog_find_listeners();
	watching = now();
}

static void __attribute__((noreturn)) run(const char *config)
{
	struct utsname os;

	uname(&os);
	pr_info("bpfroute " VERSION " running on Linux %s (%s)", os.release,
		config);
	take_lock();
	loop_init();
	watch_signals();
	prog_block_until_ready(config);
	conf_read(config, &conf);
	prog_load();
	net_watch();
	prog_watch_binds();
	prog_attach_all();
	dns_share_port();
	starting = false;
	watch_again = conf.monitor.port ? now() : 0;
	pr_info("ready");
	sd_notify(0, "READY=1");

	for (;;) {
		run_monitor(config);
		loop_wait(net_repair() || dns_waiting() || watch_again ? 1000 :
									 -1);
		if (dns_waiting())
			dns_expire();
	}
}

int main(int argc, char **argv)
{
	const char *command = argc > 1 ? argv[1] : "run";
	const char *config = argc > 2 ? argv[2] : CONF_PATH;
	int i;

	log_init(!strcmp(command, "run") || !strcmp(command, "unload"));
	libbpf_set_print(libbpf_print);
	if (!strcmp(command, "route") && argc > 2) {
		for (i = 2; i < argc; i++) {
			if (i > 2)
				putchar('\n');
			show_route(argv[i]);
		}
	} else if (!strcmp(command, "run") && argc <= 3) {
		run(config);
	} else if (!strcmp(command, "check") && argc <= 3) {
		conf_read(config, &conf);
	} else if (!strcmp(command, "stat") && argc == 2) {
		show_stat();
	} else if (!strcmp(command, "flush") && argc == 2) {
		show_flush();
	} else if (!strcmp(command, "unload") && argc == 2) {
		prog_unload();
	} else {
		die(USAGE);
	}
	return 0;
}
