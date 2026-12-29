// SPDX-License-Identifier: GPL-2.0-or-later
/* bpfroute on Android: its commands, and the daemon from start to end. The process
 * that starts it is in service.c.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <malloc.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/memfd.h>
#include <net/if.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include "address.h"
#include "app.h"
#include "apps.h"
#include "check.h"
#include "child.h"
#include "conf.h"
#include "connections.h"
#include "control.h"
#include "dns.h"
#include "endings.h"
#include "entry.h"
#include "load.h"
#include "local.h"
#include "map.h"
#include "names.h"
#include "pin.h"
#include "note.h"
#include "remove.h"
#include "service.h"
#include "shown.h"
#include "settings.h"
#include "shadowsocks.h"
#include "flows.h"
#include "journal.h"
#include "lists.h"
#include "parse.h"
#include "unlocked.h"
#include "bpf/android.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/loop.h"

#define USAGE                                                      \
	"usage: bpfroute run|check [CONFIG]\n"                     \
	"       bpfroute start|stop|reload|stat|flows|log|flush\n" \
	"       bpfroute apps [set]"

/* What holds until a configuration does: there are calls, messages and the check
 * whether a network leads anywhere, and nothing else.
 */
#define GUARD                                                            \
	"global {\n\tuplink = wlan*, rmnet_data*, v4-*, eth*\n}\n"       \
	"outbound {\n\tdirect {\n\t\ttype = direct\n\t\tdns = none\n\t}" \
	"\n}\n"                                                          \
	"route {\n\tsystem(essential) -> direct\n\tfinal -> reject\n}\n"

static struct conf in_use;

__printf(2, 0) static int libbpf_print(enum libbpf_print_level level,
				       const char *fmt, va_list ap)
{
	if (level == LIBBPF_WARN)
		log_lines(starting ? LOG_WARNING : LOG_DEBUG, fmt, ap);
	return 0;
}

static void on_child(struct watch *w, uint32_t events)
{
	struct signalfd_siginfo si;

	(void)events;
	if (read(w->fd, &si, sizeof(si)) == sizeof(si))
		children_reap();
}

static void begin(void)
{
	static struct watch children = { .ready = on_child };
	sigset_t mask;

	loop_init();
	sigemptyset(&mask);
	sigaddset(&mask, SIGCHLD);
	sigprocmask(SIG_BLOCK, &mask, NULL);
	signal(SIGPIPE, SIG_IGN);
	children.fd = signalfd(-1, &mask, SFD_CLOEXEC);
	if (children.fd < 0 || !watch_set(&children, EPOLLIN))
		die("signalfd: %s", strerror(errno));
}

static void client_started(void)
{
	connections_client();
	endings_say();
}

static void network_changed(void)
{
	if (conf->client_uid)
		local_allow(conf->client_uid);
	names_ask();
	settings_check();
}

/* background: it goes on if the service is ended by something else */
static void __noreturn run(const char *config, pid_t guard, bool background)
{
	struct utsname os;
	bool held;

	log_set_level(conf_log_level(config));
	uname(&os);
	pr_info("bpfroute " VERSION " running on Linux %s (%s)", os.release,
		config);
	begin();
	if (!background)
		prctl(PR_SET_PDEATHSIG, SIGKILL);
	service_daemon(background);
	/* before the lists are read: who changes one after that is heard */
	control_start();
	check_read(config, &in_use);
	conf = &in_use;
	log_set_level(conf->log_level);
	apps_check(conf);
	held = service_wanted() == WANT_HOLD || conf->key_missing;
	if (conf->client_uid)
		local_allow(conf->client_uid);
	if (conf->client_uid && !held)
		shadowsocks_init();
	prog_load(&in_use, held);
	loop_tick();
	apps_start();
	/* It would put its programs on what comes next. */
	if (guard && kill(guard, SIGKILL) && errno != ESRCH)
		die("guard: %s", strerror(errno));
	prog_attach(network_changed);
	connections_start();
	dns_share_port();
	loop_tick();
	if (conf->client_uid && !held)
		shadowsocks_run(client_started);
	if (held)
		pr_notice("rejecting what is for a proxy: %s",
			  conf->key_missing ?
				  "the key of a server cannot be read" :
				  "told to hold");
	else
		names_start();
	if (conf->key_missing)
		unlocked_wait();
	settings_check();
	mallopt(M_PURGE, 0);
	starting = false;
	service_is_ready();
	pr_info("ready");
	if (background) {
		service_look_after();
		shown_set(conf->key_missing ? SHOWN_NO_KEY :
			  held		    ? SHOWN_HOLD :
					      SHOWN_ON);
	}
	loop_run();
}

/* done: a descriptor that is told when the programs are attached */
static void __noreturn hold(int done, bool background)
{
	int fd = memfd_create("guard", MFD_CLOEXEC);
	char path[32];

	prctl(PR_SET_PDEATHSIG, SIGKILL);
	service_guard(background);
	begin();
	if (fd < 0 || write(fd, GUARD, strlen(GUARD)) != strlen(GUARD))
		die("guard: %s", strerror(errno));
	snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
	check_read(path, &in_use);
	conf = &in_use;
	log_set_level(LOG_WARNING);
	prog_load(&in_use, false);
	apps_start();
	prog_attach(NULL);
	starting = false;
	if (write(done, "", 1) != 1)
		die("guard: %s", strerror(errno));
	close(done);
	loop_run();
}

static void reload(const char *config)
{
	if (!service_pid())
		die("bpfroute is not running");
	if (!check_good(config))
		die("still running with the configuration before");
	service_reload();
}

/* It was told to start, and has not within a while. */
static void __noreturn not_yet(void)
{
	if (service_wanted() == WANT_OFF)
		die("stopped meanwhile by another command: bpfroute log");
	die("init has not started it yet, it goes on: bpfroute log");
}

/* As the user left it: of service.sh, when the phone starts. */
static void start(void)
{
	prog_check_kernel();
	if (!check_good(CONF_PATH))
		pr_warn("starting nevertheless, correct it and run: bpfroute reload");
	if (!service_start())
		not_yet();
}

/* The files are root's alone, the keys are among them. */
static void directories(void)
{
	if (geteuid())
		die("you must be root");
	umask(077);
	if ((mkdir(CONF_DIR, 0700) && errno != EEXIST) ||
	    (mkdir(RUN_DIR, 0700) && errno != EEXIST))
		die(RUN_DIR ": %s", strerror(errno));
	/* the program for the clients is beside this one, where only root can go:
	 * its user can start it from here
	 */
	static char path[4096];
	ssize_t n = readlink("/proc/self/exe", path, sizeof(path) - 1);

	if (n > 0 && strrchr(path, '/'))
		*strrchr(path, '/') = '\0';
	if (n < 0 || chdir(path))
		die("%s: %s", path, strerror(errno));
}

int main(int argc, char **argv)
{
	const char *command = argc > 1 ? argv[1] : "";
	const char *config = argc > 2 ? argv[2] : CONF_PATH;
	bool part = !strncmp(command, "daemon", 6) ||
		    !strncmp(command, "guard", 5) ||
		    !strcmp(command, "service");

	/* else it is "exe": run_self() of service.c */
	if (part)
		prctl(PR_SET_NAME, "bpfroute");
	log_init("bpfroute", false, part ? LOG_INFO : LOG_WARNING);
	libbpf_set_print(libbpf_print);
	if (argc > 3 && !part && strcmp(command, "app"))
		die(USAGE);
	directories();
	if (!strcmp(command, "daemon") && argc == 4) {
		run(config, atoi(argv[3]), true);
	} else if (!strcmp(command, "daemon-run") && argc == 4) {
		run(config, atoi(argv[3]), false);
	} else if (!strcmp(command, "service") && argc == 2) {
		service_run(CONF_PATH, true);
	} else if (!strcmp(command, "guard") && argc == 3) {
		hold(atoi(argv[2]), true);
	} else if (!strcmp(command, "guard-run") && argc == 3) {
		hold(atoi(argv[2]), false);
	} else if (!strcmp(command, "unlocked") && argc == 2) {
		unlocked_wait_here();
	} else if (!strcmp(command, "run")) {
		prog_check_kernel();
		if (!check_good(config))
			pr_warn("starting nevertheless, correct it and run: bpfroute reload");
		service_run(config, false);
	} else if (!strcmp(command, "boot") && argc == 2) {
		note_command(command);
		app_renew();
		if (service_wanted() != WANT_OFF)
			start();
		else
			shown_set(SHOWN_OFF);
	} else if (!strcmp(command, "start") && argc == 2) {
		bool held = service_wanted() == WANT_HOLD;

		note_command(command);
		service_want(WANT_ON);
		if (held && service_pid())
			service_reload();
		else
			start();
	} else if (!strcmp(command, "app")) {
		app_command(argv + 2);
	} else if (!strcmp(command, "check")) {
		check(config);
	} else if (!strcmp(command, "reload")) {
		note_command(command);
		reload(config);
	} else if (!strcmp(command, "stop") && argc == 2) {
		note_command(command);
		service_want(WANT_OFF);
		if (!service_stop())
			die("bpfroute is not running");
	} else if (!strcmp(command, "renew") && argc == 2) {
		/* of hotinstall.sh */
		note_command(command);
		app_renew();
		if (!service_renew())
			not_yet();
	} else if (!strcmp(command, "try") && argc == 2) {
		/* of customize.sh */
		prog_try();
	} else if (!strcmp(command, "orphan") && argc == 2) {
		/* of boot-completed.sh, and of the daemon */
		remove_orphan();
	} else if (!strcmp(command, "forget") && argc == 2) {
		/* of uninstall.sh */
		remove_files();
	} else if (!strcmp(command, "stat") && argc == 2) {
		show_stat();
	} else if (!strcmp(command, "flows") && argc == 2) {
		show_flows();
	} else if (!strcmp(command, "apps") && argc == 2) {
		check_read(CONF_PATH, &in_use);
		lists_show(&in_use);
	} else if (!strcmp(command, "apps") && !strcmp(config, "set")) {
		/* that a list is not there yet is why this is run */
		log_set_level(LOG_ERR);
		check_read(CONF_PATH, &in_use);
		log_set_level(LOG_WARNING);
		lists_set(&in_use);
	} else if (!strcmp(command, "log") && argc == 2) {
		journal_show();
	} else if (!strcmp(command, "flush") && argc == 2) {
		show_flush();
	} else {
		die(USAGE);
	}
	return 0;
}
