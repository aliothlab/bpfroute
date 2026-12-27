// SPDX-License-Identifier: GPL-2.0-or-later
/* The daemon from start to stop: the order in which things are done, its
 * children, its signals. The commands that need no daemon are in show.c.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <malloc.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/signalfd.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <systemd/sd-daemon.h>
#include "load.h"
#include "net.h"
#include "sweep.h"

/* Room of this size and more is a mapping of its own, which is gone once it is
 * freed. Unless it is set, glibc takes ever larger pieces from the heap instead
 * once some were freed.
 */
#define MAPPED_FROM (128 << 10)

#define USAGE                                                             \
	"usage: bpfroute [run [CONFIG] | check [CONFIG] | stat | flush |" \
	" route ADDRESS|NAME|URL...]"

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
		log_lines(starting ? LOG_WARNING : LOG_DEBUG, fmt, ap);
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
	if (si.ssi_signo == SIGINT) {
		pr_info("received SIGINT, shutting down");
		prog_unload();
		exit(0);
	}
	if (si.ssi_signo == SIGTERM) {
		pr_info("received SIGTERM, shutting down, programs still attached");
		state_outlast();
		exit(0);
	}
	for (;;) {
		pid_t pid = waitpid(-1, &status, WNOHANG);

		if (pid <= 0)
			break;
		if (pid == watcher)
			on_monitor_exited(status);
		else if (!shadowsocks_exited(pid, status))
			dns_child_exited(pid, status);
	}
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

static void run_monitor(void)
{
	if (!watch_again || now() < watch_again)
		return;
	watch_again = 0;
	watcher = monitor_start(bpf_map__fd(skel->maps.flow_events),
				prog_release);
	if (watching)
		prog_find_listeners();
	watching = now();
}

static void __attribute__((noreturn)) run(const char *config)
{
	struct utsname os;
	time_t swept;

	mallopt(M_MMAP_THRESHOLD, MAPPED_FROM);
	log_set_level(conf_log_level(config));
	uname(&os);
	pr_info("bpfroute " VERSION " running on Linux %s (%s)", os.release,
		config);
	state_open();
	loop_init();
	watch_signals();
	prog_recover();
	prog_block_until_ready(config);
	conf_read(config, &conf);
	log_set_level(conf.log_level);
	shadowsocks_init();
	prog_load(config);
	net_watch();
	prog_watch_wakeups();
	prog_attach_all();
	dns_share_port();
	/* only now: until here the rules of the last run hold, and what they send
	 * to a port may not be what the client there takes now
	 */
	shadowsocks_run();
	malloc_trim(0);
	starting = false;
	watch_again = conf.monitor.port ? now() : 0;
	pr_info("ready");
	sd_notify(0, "READY=1");

	swept = now();
	for (;;) {
		run_monitor();
		shadowsocks_run();
		loop_wait(net_repair() || dns_waiting() || watch_again ||
					  shadowsocks_waiting() ?
				  1000 :
				  SWEEP_EVERY * 1000);
		if (dns_waiting())
			dns_expire();
		if (now() - swept >= SWEEP_EVERY) {
			sweep(false);
			swept = now();
		}
	}
}

int main(int argc, char **argv)
{
	const char *command = argc > 1 ? argv[1] : "run";
	const char *config = argc > 2 ? argv[2] : CONF_PATH;
	int i;

	/* a command says what went wrong, the service also what it does */
	log_init("bpfroute", true,
		 strcmp(command, "run") ? LOG_WARNING : LOG_INFO);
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
	} else {
		die(USAGE);
	}
	return 0;
}
