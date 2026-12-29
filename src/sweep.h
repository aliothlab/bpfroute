/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Garbage collection for the maps written by the programs. */
#ifndef SWEEP_H
#define SWEEP_H

#include <stdbool.h>

/* interval in seconds */
#define SWEEP_EVERY 60

/* Open the pinned maps of the current configuration. Returns false if some are
 * missing. local_addrs: map with the local addresses, or -1.
 */
bool sweep_open(int local_addrs);

/* Run once. full: also evict entries from maps that are full. */
void sweep(bool full);

/* Run periodically. */
void sweep_start(void);

#endif
