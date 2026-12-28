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
#include <systemd/sd-daemon.h>
#include "answers.h"
#include "child.h"
#include "conf.h"
#include "dns.h"
#include "load.h"
#include "map.h"
#include "monitor.h"
#include "net.h"
#include "parse.h"
#include "shadowsocks.h"
#include "show.h"
#include "sockets.h"
#include "state.h"
#include "sweep.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/loop.h"

/* Room of this size and more is a mapping of its own, which is gone once it is
 * freed. Unless it is set, glibc takes ever larger pieces from the heap instead
 * once some were freed.
 */
#define MAPPED_FROM (128 << 10)

#define USAGE                                                             \
	"usage: bpfroute [run [CONFIG] | check [CONFIG] | stat | flush |" \
	" route ADDRESS|NAME|URL...]"

/* What it says when it starts is said here in other words; once it runs, this
 * program says itself what a failure means.
 */
static int __printf(2, 0)
	libbpf_print(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	if (level == LIBBPF_WARN)
		log_lines(starting ? LOG_WARNING : LOG_DEBUG, fmt, ap);
	return 0;
}

static bool start_monitor(struct supervised *s)
{
	static bool before;

	if (!monitor_start(&s->child, bpf_map__fd(skel->maps.flow_events),
			   prog_release))
		return false;
	/* the first hears of them as the programs are attached */
	if (before)
		sockets_tell_listeners();
	before = true;
	return true;
}

static void monitor_ended(struct supervised *s)
{
	(void)s;
	answers_notes(-1);
}

/* What ends as soon as it starts will do so again, and nothing depends on it. */
static struct supervised monitor = { .name = "monitor",
				     .start = start_monitor,
				     .ended = monitor_ended,
				     .again = 5,
				     .early = 0 };

static void on_signal(struct watch *w, uint32_t events)
{
	struct signalfd_siginfo si;

	(void)events;
	if (read(w->fd, &si, sizeof(si)) != sizeof(si))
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
	children_reap();
}

static void watch_signals(void)
{
	static struct watch signals = { .fd = -1, .ready = on_signal };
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
	if (!watch_set(&signals, EPOLLIN))
		die("signalfd: %s", strerror(errno));
}

static void __noreturn run(const char *config)
{
	static struct conf c;
	struct utsname os;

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
	conf_read(config, &c);
	conf = &c;
	log_set_level(conf->log_level);
	shadowsocks_init();
	prog_load(&c, config);
	loop_tick();
	net_watch();
	sockets_watch();
	prog_attach_all();
	dns_share_port();
	/* only now: until here the rules of the last run hold, and what they send
	 * to a port may not be what the client there takes now
	 */
	loop_tick();
	shadowsocks_run(NULL);
	malloc_trim(0);
	starting = false;
	pr_info("ready");
	sd_notify(0, "READY=1");

	if (conf->monitor.port)
		supervise(&monitor);
	sweep_start();
	loop_run();
}

int main(int argc, char **argv)
{
	const char *command = argc > 1 ? argv[1] : "run";
	const char *config = argc > 2 ? argv[2] : CONF_PATH;
	static struct conf checked;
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
		conf_read(config, &checked);
	} else if (!strcmp(command, "stat") && argc == 2) {
		show_stat();
	} else if (!strcmp(command, "flush") && argc == 2) {
		show_flush();
	} else {
		die(USAGE);
	}
	return 0;
}
