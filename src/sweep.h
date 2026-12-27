/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Taking out of the kernel what was noted and is of no use any more. */
#ifndef SWEEP_H
#define SWEEP_H

#include <stdbool.h>

/* seconds from one sweep to the next */
#define SWEEP_EVERY 60

/* The tables of the configuration in use, as they are pinned; false if they are
 * not all there. local_addrs: the table with this host's addresses, or -1.
 */
bool sweep_open(int local_addrs);

/* full: a table that is full loses more than what has served its time. */
void sweep(bool full);

/* From now on, time and again. */
void sweep_start(void);

#endif
