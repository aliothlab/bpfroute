/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Garbage collection for the maps written by the programs. */
#ifndef SWEEP_H
#define SWEEP_H

#include <stdbool.h>

/* interval in seconds */
#define SWEEP_EVERY 60

/* Open the pinned maps of the current configuration. Returns false if some are
 * missing. local_addrs and by_iif: maps with the local addresses and the
 * interfaces in lan, or -1.
 */
bool sweep_open(int local_addrs, int by_iif);

/* Run once. full: also evict entries from maps that are full. */
void sweep(bool full);

/* Run now and then periodically. */
void sweep_start(void);

/* The programs were detached, so flows that took another path are now forwarded:
 * close their connections and delete their connection tracking entries.
 */
void sweep_stop(void);

#endif
