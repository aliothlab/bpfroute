/* SPDX-License-Identifier: GPL-2.0-or-later */
/* One thread waits for all that a process has to do, in both programs. */
#ifndef LOOP_H
#define LOOP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/epoll.h>

#define container_of(ptr, type, member) \
	((type *)((char *)(ptr) - offsetof(type, member)))

/* A descriptor that is waited for as long as events is not 0. Level-triggered.
 */
struct watch {
	int fd;
	uint32_t events;
	void (*ready)(struct watch *w, uint32_t events);
};

/* Timers that all wait equally long stand in one queue, the next one first. */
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

void loop_init(void);
void loop_run(void) __attribute__((noreturn));
/* One round, for the tests. */
void loop_once(int64_t ms);

/* False: the kernel has no room for one more. */
bool watch_set(struct watch *w, uint32_t events);
void watch_close(struct watch *w);
/* Frees p, which has g in it, once nothing that has already happened can refer
 * to it.
 */
struct garbage {
	struct garbage *next;
	void *p;
};
void loop_free(struct garbage *g, void *p);

/* Milliseconds, as of the last time something happened. */
int64_t loop_now(void);
/* That was long ago: this process did something else before it came to wait. */
void loop_tick(void);
void timers_add(struct timers *q);
/* From now on; one that is set already starts again. */
void timer_set(struct timers *q, struct timer *t);
void timer_stop(struct timers *q, struct timer *t);

#endif
