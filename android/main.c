// SPDX-License-Identifier: GPL-2.0-or-later
/* bpfroute on Android: command line, and startup of the daemon. The process
 * that runs the daemon is in service.c.
 */
#include <errno.h>
#include <limits.h>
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
#include "app.h"
#include "apps.h"
#include "check.h"
#include "child.h"
#include "conf.h"
#include "connections.h"
#include "control.h"
#include "dns.h"
#include "endings.h"
#include "load.h"
#include "local.h"
#include "map.h"
#include "names.h"
#include "no_network.h"
#include "note.h"
#include "remove.h"
#include "service.h"
#include "show.h"
#include "shown.h"
#include "settings.h"
#include "shadowsocks.h"
#include "flows.h"
#include "handshake.h"
#include "journal.h"
#include "lists.h"
#include "parse.h"
#include "unlocked.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/loop.h"

#define USAGE                                                      \
	"usage: bpfroute run|check [CONFIG]\n"                     \
	"       bpfroute start|stop|reload|stat|flows|log|flush\n" \
	"       bpfroute apps [set]"

/* Configuration of the guard, used until the real one is loaded: only calls,
 * messages and the connectivity check are allowed.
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

static void say_start(const char *config)
{
	struct utsname os;

	uname(&os);
	pr_info("bpfroute " VERSION " running on Linux %s (%s)", os.release,
		config);
}

/* Start the client, or log why it is not started. */
static void start_client(bool held)
{
	if (held) {
		pr_notice("rejecting proxy traffic: %s",
			  conf->key_missing ?
				  "failed to read a server key" :
				  "block mode");
		return;
	}
	if (conf->client_uid)
		shadowsocks_run(client_started);
	names_start();
}

static void say_ready(bool held, bool background)
{
	starting = false;
	service_is_ready();
	pr_info("ready");
	if (!background)
		return;
	service_look_after();
	shown_set(conf->key_missing ? SHOWN_NO_KEY :
		  held		    ? SHOWN_HOLD :
				      SHOWN_ON);
}

/* background: keep running if the service process is terminated */
static void __noreturn run(const char *config, pid_t guard, bool background)
{
	bool held;

	log_set_level(conf_log_level(config));
	say_start(config);
	begin();
	if (!background)
		prctl(PR_SET_PDEATHSIG, SIGKILL);
	service_daemon(background);
	/* before reading the lists, so that no change is missed */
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
	if (conf->client_uid && !held)
		handshake_start();
	loop_tick();
	apps_start();
	/* otherwise it would attach its programs to new interfaces */
	if (guard && kill(guard, SIGKILL) && errno != ESRCH)
		die("guard: %s", strerror(errno));
	prog_attach(network_changed);
	no_network_start();
	connections_start();
	dns_share_port();
	loop_tick();
	start_client(held);
	if (conf->key_missing)
		unlocked_wait();
	settings_start();
	mallopt(M_PURGE, 0);
	say_ready(held, background);
	loop_run();
}

/* done: descriptor to write to once the programs are attached */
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
		die("still running with the previous configuration");
	service_reload();
}

/* The service has not started before the timeout. */
static void __noreturn not_yet(void)
{
	if (service_wanted() == WANT_OFF)
		die("stopped by another command, see bpfroute log");
	die("init has not started the service yet, see bpfroute log");
}

/* Start according to the state requested by the user. Called by service.sh
 * during boot.
 */
static void start(void)
{
	prog_check_kernel();
	if (!check_good(CONF_PATH))
		pr_warn("starting with an invalid configuration, correct it and run: bpfroute reload");
	if (!service_start())
		not_yet();
}

/* Create the directories, accessible only by root because they contain keys. */
static void directories(void)
{
	static char path[4096];
	ssize_t n;

	if (geteuid())
		die("you must be root");
	umask(077);
	if ((mkdir(CONF_DIR, 0700) && errno != EEXIST) ||
	    (mkdir(RUN_DIR, 0700) && errno != EEXIST))
		die(RUN_DIR ": %s", strerror(errno));
	/* the client is in the same directory and is executed relative to it,
	 * as its user has no access to the parent directories
	 */
	n = readlink("/proc/self/exe", path, sizeof(path) - 1);

	if (n > 0 && strrchr(path, '/'))
		*strrchr(path, '/') = '\0';
	if (n < 0 || chdir(path))
		die("%s: %s", path, strerror(errno));
}

/* The arguments follow the name of the command. */

static void run_daemon(char **args)
{
	run(args[0], atoi(args[1]), true);
}

static void run_daemon_here(char **args)
{
	run(args[0], atoi(args[1]), false);
}

static void run_service(char **args)
{
	(void)args;
	service_run(CONF_PATH, true);
}

static void run_guard(char **args)
{
	hold(atoi(args[0]), true);
}

static void run_guard_here(char **args)
{
	hold(atoi(args[0]), false);
}

static void run_unlocked(char **args)
{
	(void)args;
	unlocked_wait_here();
}

static void run_here(char **args)
{
	const char *config = args[0] ?: CONF_PATH;

	prog_check_kernel();
	if (!check_good(config))
		pr_warn("starting with an invalid configuration, correct it and run: bpfroute reload");
	service_run(config, false);
}

/* called by service.sh */
static void run_boot(char **args)
{
	(void)args;
	note_command("boot");
	app_renew();
	if (service_wanted() != WANT_OFF)
		start();
	else
		shown_set(SHOWN_OFF);
}

static void run_start(char **args)
{
	const bool held = service_wanted() == WANT_HOLD;

	(void)args;
	note_command("start");
	service_want(WANT_ON);
	if (held && service_pid())
		service_reload();
	else
		start();
}

static void run_stop(char **args)
{
	(void)args;
	note_command("stop");
	service_want(WANT_OFF);
	if (!service_stop())
		die("bpfroute is not running");
}

static void run_check(char **args)
{
	check(args[0] ?: CONF_PATH);
}

static void run_reload(char **args)
{
	note_command("reload");
	reload(args[0] ?: CONF_PATH);
}

/* called by hotinstall.sh */
static void run_renew(char **args)
{
	(void)args;
	note_command("renew");
	app_renew();
	if (!service_renew())
		not_yet();
}

/* called by customize.sh */
static void run_try(char **args)
{
	(void)args;
	prog_try();
}

/* called by boot-completed.sh and by the daemon */
static void run_orphan(char **args)
{
	(void)args;
	remove_orphan();
}

/* called by uninstall.sh */
static void run_forget(char **args)
{
	(void)args;
	remove_files();
}

static void run_stat(char **args)
{
	(void)args;
	show_stat();
}

static void run_flows(char **args)
{
	(void)args;
	show_flows();
}

static void run_apps(char **args)
{
	if (!args[0]) {
		check_read(CONF_PATH, &in_use);
		lists_show(&in_use);
		return;
	}
	if (strcmp(args[0], "set"))
		die(USAGE);
	/* no warning about a missing list, which this command creates */
	log_set_level(LOG_ERR);
	check_read(CONF_PATH, &in_use);
	log_set_level(LOG_WARNING);
	lists_set(&in_use);
}

static void run_log(char **args)
{
	(void)args;
	journal_show();
}

static void run_flush(char **args)
{
	(void)args;
	show_flush();
}

/* least, most: number of arguments. part: internal command that runs a process
 * of the service.
 */
static const struct command {
	const char *name;
	int least, most;
	bool part;
	void (*run)(char **args);
} commands[] = {
	{ "daemon", 2, 2, true, run_daemon },
	{ "daemon-run", 2, 2, true, run_daemon_here },
	{ "service", 0, 0, true, run_service },
	{ "guard", 1, 1, true, run_guard },
	{ "guard-run", 1, 1, true, run_guard_here },
	{ "unlocked", 0, 0, false, run_unlocked },
	{ "run", 0, 1, false, run_here },
	{ "boot", 0, 0, false, run_boot },
	{ "start", 0, 0, false, run_start },
	{ "stop", 0, 0, false, run_stop },
	{ "app", 0, INT_MAX, false, app_command },
	{ "check", 0, 1, false, run_check },
	{ "reload", 0, 1, false, run_reload },
	{ "renew", 0, 0, false, run_renew },
	{ "try", 0, 0, false, run_try },
	{ "orphan", 0, 0, false, run_orphan },
	{ "forget", 0, 0, false, run_forget },
	{ "stat", 0, 0, false, run_stat },
	{ "flows", 0, 0, false, run_flows },
	{ "apps", 0, 1, false, run_apps },
	{ "log", 0, 0, false, run_log },
	{ "flush", 0, 0, false, run_flush },
};

static const struct command *find_command(int argc, char **argv)
{
	const struct command *c;

	for (c = commands; argc > 1 && c < commands + ARRAY_SIZE(commands); c++)
		if (!strcmp(argv[1], c->name) && argc - 2 >= c->least &&
		    argc - 2 <= c->most)
			return c;
	return NULL;
}

int main(int argc, char **argv)
{
	const struct command *c = find_command(argc, argv);

	/* the name would be "exe" after run_self() of service.c */
	if (c && c->part)
		prctl(PR_SET_NAME, "bpfroute");
	log_init("bpfroute", false, c && c->part ? LOG_INFO : LOG_WARNING);
	libbpf_set_print(libbpf_print);
	if (!c)
		die(USAGE);
	directories();
	c->run(argv + 2);
	return 0;
}
