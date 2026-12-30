// SPDX-License-Identifier: GPL-2.0-or-later
/* See remove.h. Uninstalling the app stops the service, so this must be
 * certain: packages.list is rewritten with every change, and an update removes
 * the old package before adding the new one. Therefore the result is confirmed
 * by the package manager.
 */
#define pr_fmt(...) "remove: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "apps.h"
#include "check.h"
#include "child.h"
#include "cmd.h"
#include "conf.h"
#include "managed.h"
#include "note.h"
#include "remove.h"
#include "service.h"
#include "lib/compiler.h"
#include "lib/log.h"

#define LOOK_AGAIN 5 /* seconds */
#define WITHIN 10000 /* ms */
/* package that is always installed */
#define SYSTEM_NAME "android"

/* Whether the key of the server is stored by the app. Without it, the proxy
 * cannot be used.
 */
static bool needs_app(const struct conf *c)
{
	int i;

	for (i = 0; i < c->nouts; i++)
		if (c->outs[i].key && !strcmp(c->outs[i].key, APP_KEY))
			return true;
	return false;
}

#define NEEDS_APP 2 /* exit status, 1 is used by die() */

/* Returns true if the configuration does not depend on the app, or is invalid.
 * Uses a child process, because an invalid configuration exits.
 */
static bool useful_alone(void)
{
	static struct conf c;
	pid_t pid;
	int status;

	if (access(CONF_PATH, F_OK))
		return false;
	pid = fork();
	if (!pid) {
		log_set_level(LOG_CRIT);
		check_read(CONF_PATH, &c);
		_exit(needs_app(&c) ? NEEDS_APP : 0);
	}
	return pid < 0 || waitpid(pid, &status, 0) != pid ||
	       !WIFEXITED(status) || WEXITSTATUS(status) != NEEDS_APP;
}

struct looking {
	bool any, app;
};

static void look(void *ctx, const char *name, __u32 uid, const char *groups)
{
	struct looking *l = ctx;

	(void)uid;
	(void)groups;
	l->any = true;
	l->app |= !strcmp(name, APP_NAME);
}

/* For all users. An empty or unreadable list is ignored. */
static bool not_listed(void)
{
	struct looking l = {};

	return apps_listed(look, &l) && l.any && !l.app;
}

/* Find a line in the output of "cmd package list packages". */
static bool has_line(const char *text, const char *name)
{
	const size_t len = strlen(name);

	for (; text; text = strchr(text, '\n')) {
		text += *text == '\n';
		if (!strncmp(text, "package:", 8) &&
		    !strncmp(text + 8, name, len) &&
		    strchr("\r\n", text[8 + len]))
			return true;
	}
	return false;
}

/* -u includes packages with retained data, and packages that are being updated.
 */
static bool is_gone(void)
{
	const char *const argv[] = { "cmd",	 "package", "list",
				     "packages", "-u",	    NULL };
	char *text;
	bool gone;

	if (!not_listed())
		return false;
	sleep(LOOK_AGAIN);
	if (!not_listed())
		return false;
	text = cmd_says(argv, WITHIN);
	gone = has_line(text, SYSTEM_NAME) && !has_line(text, APP_NAME);
	free(text);
	return gone;
}

void remove_files(void)
{
	static const char *const paths[] = { CONF_PATH, CONF_PATH ".old" };
	size_t i;
	int list;

	for (i = 0; i < ARRAY_SIZE(paths); i++)
		if (managed_written(paths[i]))
			unlink(paths[i]);
	service_unwant();
	/* written by the user, and still usable */
	if (!access(CONF_PATH, F_OK))
		return;
	for (list = 0; list < LISTS; list++)
		unlink(managed_list(list));
	unlink(DEFAULT_PATH);
}

static void unlist(void)
{
	const char *const argv[] = { "ksud", "module", "uninstall", MODULE_ID,
				     NULL };
	int status = 0, none;
	pid_t pid = fork();

	if (!pid) {
		none = open("/dev/null", O_RDWR | O_CLOEXEC);
		if (none >= 0 && dup2(none, STDIN_FILENO) >= 0 &&
		    dup2(none, STDOUT_FILENO) >= 0 &&
		    dup2(none, STDERR_FILENO) >= 0)
			execv(KSUD, (char *const *)argv);
		_exit(1);
	}
	while (pid > 0 && waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	if (pid < 0 || status)
		die("ksud module uninstall failed");
}

void remove_module(void)
{
	service_want(WANT_OFF);
	service_stop();
	remove_files();
	unlist();
}

void remove_orphan(void)
{
	if (useful_alone() || !is_gone())
		return;
	note("the app has been uninstalled, removing the module");
	remove_module();
}

/* The packages have changed again while the process was running. */
static bool look_again;

static void looked(struct child *c, int status)
{
	(void)c;
	(void)status;
	if (look_again)
		remove_look();
}

void remove_look(void)
{
	static struct child child = { .exited = looked };
	const char *const argv[] = { "bpfroute", "orphan", NULL };
	sigset_t none;

	look_again = child.pid;
	if (child.pid || !needs_app(conf) || !not_listed())
		return;
	switch (child_fork(&child)) {
	case -1:
		pr_warn("fork: %s", strerror(errno));
		break;
	case 0:
		sigemptyset(&none);
		sigprocmask(SIG_SETMASK, &none, NULL);
		/* it stops the daemon and must keep running */
		setsid();
		execv("/proc/self/exe", (char *const *)argv);
		die("/proc/self/exe: %s", strerror(errno));
	default:
		break;
	}
}
