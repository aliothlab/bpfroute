// SPDX-License-Identifier: GPL-2.0-or-later
/* What a process of this project waits for: its descriptors and its timers. */
#include <errno.h>
#include <malloc.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "log.h"
#include "loop.h"

static int epoll = -1;
static int64_t now;
static struct timers *queues;
static struct garbage *garbage;

/* What was freed goes back to the kernel a minute later. By itself malloc gives
 * back only what is at the end, and one long connection there keeps all that
 * thousands of others had.
 */
static void trim(struct timer *t);
static struct timers trims = { .ms = 60000, .fire = trim };
static struct timer trimming;

static void trim(struct timer *t)
{
	(void)t;
	malloc_trim(0);
}

void loop_tick(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	now = ts.tv_sec * 1000ll + ts.tv_nsec / 1000000;
}

void loop_init(void)
{
	epoll = epoll_create1(EPOLL_CLOEXEC);
	if (epoll < 0)
		die("epoll_create1: %s", strerror(errno));
	loop_tick();
	timers_add(&trims);
}

int64_t loop_now(void)
{
	return now;
}

/* With no events at all epoll would still report that the other end has gone,
 * again and again, so then the descriptor is taken out.
 */
bool watch_set(struct watch *w, uint32_t events)
{
	struct epoll_event ev = { .events = events, .data.ptr = w };
	int op;

	if (events == w->events)
		return true;
	op = !events   ? EPOLL_CTL_DEL :
	     w->events ? EPOLL_CTL_MOD :
			 EPOLL_CTL_ADD;
	if (epoll_ctl(epoll, op, w->fd, &ev)) {
		pr_ratelimited(LOG_WARNING, "failed to watch descriptor: %s",
			       strerror(errno));
		return false;
	}
	w->events = events;
	return true;
}

void watch_close(struct watch *w)
{
	if (w->fd < 0)
		return;
	watch_set(w, 0);
	close(w->fd);
	w->fd = -1;
}

void loop_free(struct garbage *g, void *p)
{
	g->p = p;
	g->next = garbage;
	garbage = g;
}

void timers_add(struct timers *q)
{
	q->more = queues;
	queues = q;
}

void timer_stop(struct timers *q, struct timer *t)
{
	if (!t->at)
		return;
	*(t->prev ? &t->prev->next : &q->first) = t->next;
	*(t->next ? &t->next->prev : &q->last) = t->prev;
	t->at = 0;
}

void timer_set(struct timers *q, struct timer *t)
{
	timer_stop(q, t);
	t->at = now + q->ms;
	t->next = NULL;
	t->prev = q->last;
	*(q->last ? &q->last->next : &q->first) = t;
	q->last = t;
}

void loop_once(int64_t ms)
{
	struct epoll_event ev[64];
	struct garbage *g;
	struct timers *q;
	struct timer *t;
	struct watch *w;
	int64_t left;
	int i, n;

	for (q = queues; q; q = q->more) {
		if (!q->first)
			continue;
		left = q->first->at > now ? q->first->at - now : 0;
		if (ms < 0 || left < ms)
			ms = left;
	}
	n = epoll_wait(epoll, ev, 64, ms);
	if (n < 0 && errno != EINTR)
		die("epoll_wait: %s", strerror(errno));
	loop_tick();
	for (i = 0; i < n; i++) {
		w = ev[i].data.ptr;
		/* closed or stopped by one of those before it */
		if (w->fd >= 0 && w->events)
			w->ready(w, ev[i].events);
	}
	for (q = queues; q; q = q->more)
		while ((t = q->first) && t->at <= now) {
			timer_stop(q, t);
			q->fire(t);
		}
	while ((g = garbage)) {
		garbage = g->next;
		free(g->p);
		if (!trimming.at)
			timer_set(&trims, &trimming);
	}
}

void loop_run(void)
{
	for (;;)
		loop_once(-1);
}
