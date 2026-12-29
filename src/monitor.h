/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Monitor process, see monitor.c. */
#ifndef MONITOR_H
#define MONITOR_H

#include <stdbool.h>

struct child;

/* seen is the ring buffer with the events. release() drops the resources of the
 * parent. Returns false on failure.
 */
bool monitor_start(struct child *c, int seen, void (*release)(void));

#endif
