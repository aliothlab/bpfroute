// SPDX-License-Identifier: GPL-2.0-or-later
/* The processes that the daemon starts, see child.h. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "child.h"
#include "lib/container_of.h"
#include "lib/log.h"

static struct child *children;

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

pid_t child_fork(struct child *c)
{
	pid_t pid = fork();

	if (pid <= 0)
		return pid;
	c->pid = pid;
	c->next = children;
	children = c;
	return pid;
}

void children_reap(void)
{
	struct child **at, *c;
	int status;
	pid_t pid;

	while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
		for (at = &children; *at && (*at)->pid != pid;
		     at = &(*at)->next)
			;
		c = *at;
		if (!c)
			continue;
		*at = c->next;
		c->pid = 0;
		c->exited(c, status);
	}
}

static void supervised_start_in(struct supervised *s, int seconds)
{
	s->clock.ms = seconds * 1000;
	timer_set(&s->clock, &s->timer);
}

static void supervised_start(struct timer *t)
{
	struct supervised *s = container_of(t, struct supervised, timer);

	s->since = loop_now();
	if (s->start(s))
		return;
	pr_ratelimited(LOG_WARNING, "%s: failed to start: %s, retrying in %d s",
		       s->name, strerror(errno), CHILD_RETRY);
	supervised_start_in(s, CHILD_RETRY);
}

static void supervised_exited(struct child *c, int status)
{
	struct supervised *s = container_of(c, struct supervised, child);
	bool early = loop_now() - s->since < CHILD_EARLY * 1000;
	/* what something else has ended has not failed */
	bool killed = WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
	int wait = early && !killed ? s->early : s->again;
	char text[CHILD_STATUS];

	if (s->ended)
		s->ended(s);
	if (s->restarts) {
		s->restarts = false;
		supervised_start_in(s, 0);
		return;
	}
	child_status_str(status, text);
	if (!wait) {
		pr_err("%s: %s, not restarting", s->name, text);
		return;
	}
	pr_warn("%s: %s, restarting in %d s", s->name, text, wait);
	supervised_start_in(s, wait);
}

void supervise(struct supervised *s)
{
	s->child.exited = supervised_exited;
	s->clock.fire = supervised_start;
	timers_add(&s->clock);
	supervised_start(&s->timer);
}

void supervise_again(struct supervised *s)
{
	if (!s->child.pid) {
		supervised_start_in(s, 0);
		return;
	}
	s->restarts = true;
	kill(s->child.pid, SIGTERM);
}
