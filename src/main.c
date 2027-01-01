// SPDX-License-Identifier: GPL-2.0-or-later
/* Main program: startup, child processes and signals of the daemon. The
 * commands that do not need the daemon are in show.c.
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
#include <sys/socket.h>
#include <sys/utsname.h>
#include <systemd/sd-daemon.h>
#include "child.h"
#include "conf.h"
#include "disconnect.h"
#include "dns.h"
#include "handshake.h"
#include "load.h"
#include "map.h"
#include "monitor.h"
#include "parse.h"
#include "privileges.h"
#include "shadowsocks.h"
#include "show.h"
#include "sockets.h"
#include "state.h"
#include "sweep.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/loop.h"

/* Allocations of at least this size use mmap() and are returned to the kernel
 * when freed. Setting it disables the dynamic threshold of glibc.
 */
#define MAPPED_FROM (128 << 10)

#define USAGE                                                             \
	"usage: bpfroute [run [CONFIG] | check [CONFIG] | stat | flush |" \
	" route ADDRESS|NAME|URL...]"

/* libbpf messages are warnings during startup, and debug messages later, when
 * the callers report the errors themselves.
 */
static int __printf(2, 0)
	libbpf_print(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	if (level == LIBBPF_WARN)
		log_lines(starting ? LOG_WARNING : LOG_DEBUG, fmt, ap);
	return 0;
}

/* The relay reports responses to the monitor through this socket pair. */
static int notes[2] = { -1, -1 };

static bool start_monitor(struct supervised *s)
{
	static bool before;

	if (!monitor_start(&s->child, bpf_map__fd(skel->maps.flow_events),
			   notes[1], prog_release))
		return false;
	/* the first monitor receives them when the programs are attached */
	if (before)
		sockets_tell_listeners();
	before = true;
	return true;
}

/* The monitor is not essential, so it is not restarted if it exits early. */
static struct supervised monitor = { .name = "monitor",
				     .start = start_monitor,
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

static void start_relay(void)
{
	if (conf->monitor.port &&
	    socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK,
		       0, notes))
		die("socketpair: %s", strerror(errno));
	if (conf->hijacks)
		dns_start(notes[0], prog_release);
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
	start_relay();
	if (conf->client_uid)
		handshake_init();
	loop_tick();
	sockets_watch();
	prog_attach_all();
	/* Not earlier: until now the previous rules are active, and a port may
	 * have belonged to another outbound.
	 */
	loop_tick();
	shadowsocks_run();
	privileges_keep(shadowsocks_caps() |
			(conf->monitor.port || conf->hijacks ? CAPS_USER : 0));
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

	/* commands only print errors, the service also logs its actions */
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
	} else if (!strcmp(command, "disconnect") && argc == 2) {
		/* only for bpfroute-disconnect.service, not in the usage */
		disconnect_clients();
	} else {
		die(USAGE);
	}
	return 0;
}
