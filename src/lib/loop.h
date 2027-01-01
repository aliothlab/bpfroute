/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Single-threaded event loop used by both programs. */
#ifndef LOOP_H
#define LOOP_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/epoll.h>
#include "compiler.h"

/* A watched descriptor, level-triggered. Not watched while events is 0. */
struct watch {
	int fd;
	uint32_t events;
	void (*ready)(struct watch *w, uint32_t events);
};

/* Timers with the same timeout share a queue, ordered by expiry. */
struct timer {
	struct timer *prev, *next;
	int64_t at;
};

struct timers {
	struct timer *first, *last;
	int64_t ms;
	void (*fire)(struct timer *t);
	struct timers *more;
};

/* A child process can call this again to start with an empty loop. */
void loop_init(void);
void __noreturn loop_run(void);
/* Run a single iteration, for tests. */
void loop_once(int64_t ms);

/* Returns false if the kernel is out of memory. */
bool watch_set(struct watch *w, uint32_t events);
void watch_close(struct watch *w);
/* Free p, which contains g, after all pending events have been handled. */
struct garbage {
	struct garbage *next;
	void *p;
};

void loop_free(struct garbage *g, void *p);

/* Time of the last event in milliseconds. */
int64_t loop_now(void);
/* Update the time after a long operation outside the loop. */
void loop_tick(void);
void timers_add(struct timers *q);
/* Start a timer, or restart it if it is already running. */
void timer_set(struct timers *q, struct timer *t);
void timer_stop(struct timers *q, struct timer *t);

#endif
