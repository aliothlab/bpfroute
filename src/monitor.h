/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The process that serves the web page: see monitor.c. */
#ifndef MONITOR_H
#define MONITOR_H

#include <stdbool.h>

struct child;

/* seen: the ring buffer with the events; release: what the child gives back.
 * False if there was no room for it.
 */
bool monitor_start(struct child *c, int seen, void (*release)(void));

#endif
