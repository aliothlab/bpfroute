// SPDX-License-Identifier: GPL-2.0-only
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

#define USAGE                                                              \
	"usage: bpfroute [run [CONFIG] | check [CONFIG] | stat | forget |" \
	" unload | route ADDRESS|NAME|URL...]"

struct conf conf;
static pid_t watcher;
static time_t watching;
static time_t watch_again;

/* What it says when it starts is said here in other words; once it runs, this
 * program says itself what a failure means.
 */
static int libbpf_says(enum libbpf_print_level level, const char *fmt,
		       va_list ap)
{
	if (level == LIBBPF_WARN)
		log_text(starting ? LOG_WARNING : LOG_DEBUG, fmt, ap);
	return 0;
}

static void on_monitor_exited(int status)
{
	bool again = now() - watching >= 10;
	const char *then = again ? "started again in 5 s" : "not started again";
	int level = again ? LOG_WARNING : LOG_ERR;

	dns_notes(-1);
	watcher = 0;
	if (again)
		watch_again = now() + 5;
	if (WIFSIGNALED(status))
		log_line(level, "monitor: killed by SIG%s, %s",
			 sigabbrev_np(WTERMSIG(status)), then);
	else
		log_line(level, "monitor: ended with status %d, %s",
			 WEXITSTATUS(status), then);
}

static void on_signal(struct source *src)
{
	struct signalfd_siginfo si;
	int status;

	if (read(src->fd, &si, sizeof(si)) != sizeof(si))
		return;
	if (si.ssi_signo != SIGCHLD) {
		pr_info("SIG%s: stopping; what is attached stays and goes on routing",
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
	watch(&signals);
}

static void run_monitor(const char *config)
{
	if (!watch_again || now() < watch_again)
		return;
	watch_again = 0;
	watcher = monitor_start(config, bpf_map__fd(skel->maps.seen), release);
	if (watching)
		find_listeners();
	watching = now();
}

static void __attribute__((noreturn)) run(const char *config)
{
	struct utsname os;

	uname(&os);
	pr_info("version " VERSION " starts on Linux %s with %s", os.release,
		config);
	take_lock();
	watch_init();
	watch_signals();
	keep_host(config);
	conf_read(config, &conf);
	load();
	net_watch();
	watch_binds();
	attach_all();
	dns_share_port();
	starting = false;
	watch_again = conf.monitor.port ? now() : 0;
	pr_info("ready");
	sd_notify(0, "READY=1");

	for (;;) {
		run_monitor(config);
		wait_for_events(
			net_mend() || dns_waiting() || watch_again ? 1000 : -1);
		if (dns_waiting())
			dns_expire();
	}
}

int main(int argc, char **argv)
{
	const char *command = argc > 1 ? argv[1] : "run";
	const char *config = argc > 2 ? argv[2] : CONF_PATH;
	int i;

	log_init(!strcmp(command, "run"));
	libbpf_set_print(libbpf_says);
	if (!strcmp(command, "route") && argc > 2) {
		for (i = 2; i < argc; i++)
			show_route(argv[i]);
	} else if (!strcmp(command, "run") && argc <= 3) {
		run(config);
	} else if (!strcmp(command, "check") && argc <= 3) {
		conf_read(config, &conf);
	} else if (!strcmp(command, "stat") && argc == 2) {
		show_stat();
	} else if (!strcmp(command, "forget") && argc == 2) {
		show_forget();
	} else if (!strcmp(command, "unload") && argc == 2) {
		unload();
	} else {
		die(USAGE);
	}
	return 0;
}
