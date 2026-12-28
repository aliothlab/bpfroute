/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Queries over TCP: see worker.c. */
#ifndef WORKER_H
#define WORKER_H

#include "relay.h"

/* what a child gives back before it reads anything */
void workers_init(void (*release)(void));
/* Serves this connection in a child of its own. The descriptor is the caller's
 * still.
 */
void worker_start(int client, const struct asker *asker);

#endif
