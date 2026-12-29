/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Queries over TCP: see worker.c. */
#ifndef WORKER_H
#define WORKER_H

#include "bpf/abi.h"

/* what a child gives back before it reads anything */
void workers_init(int sock_info, void (*release)(void));
/* Serves this connection in a child of its own. The descriptor is the caller's
 * still.
 */
void worker_start(int client, const struct ip *from,
		  const struct dns_query_src *query);

#endif
