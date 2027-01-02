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
/* Call first in a child process that does not execve(2). Sets the name shown by
 * ps(1), at most 15 characters, unblocks signals, and closes all descriptors
 * except stderr and below, and these, which are changed to new numbers. Those
 * that are negative are ignored. release() drops the other resources of the
 * parent.
 */
void child_detach(const char *name, int *const fds[], int n,
		  void (*release)(void));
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
	/* Delay in seconds before it is restarted. early is used if it ran for
	 * less than CHILD_EARLY. 0 means never.
	 */
	int again, early;
	int64_t since;
	struct timers clock; /* because each delay needs its own queue */
	struct timer timer;
};

/* in seconds */
#define CHILD_EARLY 10
#define CHILD_RETRY 5

void supervise(struct supervised *s);

#endif
