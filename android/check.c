// SPDX-License-Identifier: GPL-2.0-or-later
/* See check.h. */
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
#include "apps.h"
#include "check.h"
#include "conf.h"
#include "load.h"
#include "parse.h"
#include "lib/log.h"

void check_read(const char *path, struct conf *c)
{
	conf_read(path, c);
	if (!c->nuplinks)
		die("%s: missing uplink in section global", path);
	prog_check_rules(c);
}

void check(const char *path)
{
	static struct conf c;

	check_read(path, &c);
	apps_check(&c);
}

bool check_good(const char *path)
{
	pid_t pid = fork();
	int status;

	if (!pid) {
		check(path);
		_exit(0);
	}
	return pid > 0 && waitpid(pid, &status, 0) == pid && !status;
}
