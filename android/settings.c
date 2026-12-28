// SPDX-License-Identifier: GPL-2.0-or-later
/* With a name in "Private DNS" netd encrypts every query, all under a number of
 * its own, and never falls back. That is the user's to change, here it is only
 * said.
 *
 * cmd hands what it writes to over to system_server, which may not have a file of
 * /data/adb: then nothing is answered at all. So it has a pipe and /dev/null.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "settings: " __VA_ARGS__
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>
#include "child.h"
#include "conf.h"
#include "settings.h"
#include "lib/log.h"

#define CMD "/system/bin/cmd"

static struct child child;
static int answer = -1;

static void answered(struct child *c, int status)
{
	static bool said;
	char mode[64] = "", how[CHILD_STATUS];
	bool strict;

	(void)c;
	if (read(answer, mode, sizeof(mode) - 1) <= 0)
		mode[0] = '\0';
	close(answer);
	if (status || !mode[0])
		pr_warn("Private DNS is not known, cmd settings %s",
			child_status_str(status, how));
	strict = !strncmp(mode, "hostname", 8);
	if (strict && !said)
		pr_warn("Private DNS has a host name: its queries are encrypted, no domain() holds for any app; set it to Automatic or Off");
	said = strict;
}

void settings_check(void)
{
	char *argv[] = { "cmd",	   "settings",	       "get",
			 "global", "private_dns_mode", NULL };
	sigset_t unblocked;
	int fds[2], none;
	pid_t pid;

	if (!conf->hijacks || child.pid || access(CMD, X_OK) ||
	    pipe2(fds, O_CLOEXEC | O_NONBLOCK))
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
		execv(CMD, argv);
		_exit(1);
	}
	answer = fds[0];
	close(fds[1]);
	if (pid < 0)
		close(answer);
}
