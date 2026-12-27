// SPDX-License-Identifier: GPL-2.0-or-later
/* What is common to the processes that the daemon starts. */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include "child.h"

const char *child_status_str(int status, char text[CHILD_STATUS])
{
	if (WIFSIGNALED(status))
		snprintf(text, CHILD_STATUS, "terminated by signal SIG%s",
			 sigabbrev_np(WTERMSIG(status)) ?: "RT");
	else
		snprintf(text, CHILD_STATUS, "exited with status %d",
			 WEXITSTATUS(status));
	return text;
}
