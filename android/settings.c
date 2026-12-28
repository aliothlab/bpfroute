// SPDX-License-Identifier: GPL-2.0-or-later
/* With a name in "Private DNS" netd encrypts every query, all under a number of
 * its own, and never falls back. That is the user's to change, here it is only
 * said.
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
	char mode[64] = "";
	bool strict;

	(void)c;
	(void)status;
	if (read(answer, mode, sizeof(mode) - 1) < 0)
		mode[0] = '\0';
	close(answer);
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
	int fds[2];
	pid_t pid;

	if (!conf->hijacks || child.pid || access(CMD, X_OK) ||
	    pipe2(fds, O_CLOEXEC | O_NONBLOCK))
		return;
	child.exited = answered;
	pid = child_fork(&child);
	if (!pid) {
		sigemptyset(&unblocked);
		sigprocmask(SIG_SETMASK, &unblocked, NULL);
		dup2(fds[1], STDOUT_FILENO);
		alarm(30);
		execv(CMD, argv);
		_exit(1);
	}
	answer = fds[0];
	close(fds[1]);
	if (pid < 0)
		close(answer);
}
