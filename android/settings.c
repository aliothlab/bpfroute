// SPDX-License-Identifier: GPL-2.0-or-later
/* "Private DNS". With a host name there netd encrypts every query, all under a number
 * of its own, and never falls back: PrivateDnsConfiguration.cpp. So the rules let them
 * go then, private-dns(automatic) does not hold, and it is said what that means.
 *
 * SettingsProvider writes its file anew within two seconds of a change. What is in
 * it is asked for with cmd: the format is no interface.
 *
 * cmd hands what it writes to over to system_server, which may not have a file
 * of /data/adb: then nothing is answered at all. So it has a pipe and
 * /dev/null.
 */
#define pr_fmt(...) "settings: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>
#include "apps.h"
#include "child.h"
#include "conf.h"
#include "settings.h"
#include "written.h"
#include "lib/log.h"

#define SETTINGS_DIR "/data/system/users/0"

static struct child child;
static int answer = -1;
/* it has changed since cmd was started */
static bool again;
static bool named;

bool settings_private_dns_automatic(void)
{
	return !named;
}

static void say(void)
{
	if (!named)
		pr_info("Private DNS has no host name any more");
	else if (conf->private_dns)
		pr_notice(
			"Private DNS has a host name: the system encrypts all queries, they go by the rules for the system; no domain() holds for any app, and an app without network can still resolve names");
	else
		pr_warn("Private DNS has a host name: its queries are encrypted, no domain() holds for any app; set it to Automatic or Off");
}

static void answered(struct child *c, int status)
{
	char mode[64] = "", how[CHILD_STATUS];
	bool now;

	(void)c;
	if (read(answer, mode, sizeof(mode) - 1) <= 0)
		mode[0] = '\0';
	close(answer);
	if (status || !mode[0])
		pr_warn("Private DNS is not known, cmd settings %s",
			child_status_str(status, how));
	now = !strncmp(mode, "hostname", 8);
	if (now != named) {
		named = now;
		say();
		if (conf->private_dns)
			apps_again();
	}
	if (again)
		settings_check();
}

void settings_check(void)
{
	const char *const argv[] = { "cmd",    "settings",	   "get",
				     "global", "private_dns_mode", NULL };
	sigset_t unblocked;
	int fds[2], none;
	pid_t pid;

	again = child.pid;
	if ((!conf->hijacks && !conf->private_dns) || child.pid ||
	    access(CMD, X_OK) || pipe2(fds, O_CLOEXEC | O_NONBLOCK))
		return;
	child.exited = answered;
	pid = child_fork(&child);
	if (!pid) {
		sigemptyset(&unblocked);
		sigprocmask(SIG_SETMASK, &unblocked, NULL);
		none = open("/dev/null", O_RDWR | O_CLOEXEC);
		if (none < 0 || dup2(none, STDIN_FILENO) < 0 ||
		    dup2(fds[1], STDOUT_FILENO) < 0 ||
		    dup2(none, STDERR_FILENO) < 0)
			_exit(1);
		alarm(30);
		execv(CMD, (char *const *)argv);
		_exit(1);
	}
	answer = fds[0];
	close(fds[1]);
	if (pid < 0)
		close(answer);
}

void settings_start(void)
{
	static struct written settings = { .name = "settings_global.xml",
					   .again = settings_check };

	if (!written_watch(&settings, SETTINGS_DIR))
		pr_warn("inotify: " SETTINGS_DIR
			": %s, a change of Private DNS is seen when the network changes",
			strerror(errno));
	settings_check();
}
