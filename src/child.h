/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The processes that the daemon starts: who hears of their end, and which of
 * them are started again.
 */
#ifndef CHILD_H
#define CHILD_H

#include <sys/types.h>
#include "lib/loop.h"

struct child {
	pid_t pid; /* 0 while there is none */
	/* when it has ended, status as by waitpid(2) */
	void (*exited)(struct child *c, int status);
	struct child *next;
};

/* As fork(2). */
pid_t child_fork(struct child *c);
/* On SIGCHLD. */
void children_reap(void);

#define CHILD_STATUS 64
/* How it has ended, in words. */
const char *child_status_str(int status, char text[CHILD_STATUS]);

/* One that is to run for as long as this process does. */
struct supervised {
	struct child child;
	const char *name; /* what its lines begin with */
	/* child_fork() and what goes with it, false if there was no room */
	bool (*start)(struct supervised *s);
	/* what goes with its end, if anything */
	void (*ended)(struct supervised *s);
	/* Seconds until it is started again, and that if it ran for less than
	 * CHILD_EARLY, unless something else has killed it; 0 is never.
	 */
	int again, early;
	bool restarts;
	int64_t since;
	struct timers clock; /* the two times differ */
	struct timer timer;
};

/* seconds */
#define CHILD_EARLY 10
#define CHILD_RETRY 5

void supervise(struct supervised *s);
/* It is to end, if it has not, and is started again at once. */
void supervise_again(struct supervised *s);

#endif
