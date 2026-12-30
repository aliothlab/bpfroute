/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Child processes: notification when they exit, and restarting them. */
#ifndef CHILD_H
#define CHILD_H

#include <sys/types.h>
#include "lib/loop.h"

struct child {
	pid_t pid; /* 0 if not running */
	/* called on exit, status as returned by waitpid(2) */
	void (*exited)(struct child *c, int status);
	struct child *next;
};

/* Like fork(2). */
pid_t child_fork(struct child *c);
/* Call on SIGCHLD. */
void children_reap(void);

#define CHILD_STATUS 64
/* Describe an exit status. */
const char *child_status_str(int status, char text[CHILD_STATUS]);

/* A process that runs as long as the daemon. */
struct supervised {
	struct child child;
	const char *name; /* prefix of its log messages */
	/* calls child_fork(), returns false if that failed */
	bool (*start)(struct supervised *s);
	/* optional cleanup after it has exited */
	void (*ended)(struct supervised *s);
	/* Seconds until it is started again, and that if it ran for less than
	 * CHILD_EARLY, unless something else has killed it; 0 is never.
	 */
	int again, early;
	bool restarts;
	int64_t since;
	struct timers clock; /* because each delay needs its own queue */
	struct timer timer;
};

/* in seconds */
#define CHILD_EARLY 10
#define CHILD_RETRY 5

void supervise(struct supervised *s);
/* It is to end, if it has not, and is started again at once. */
void supervise_again(struct supervised *s);

#endif
