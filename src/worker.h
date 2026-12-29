/* SPDX-License-Identifier: GPL-2.0-or-later */
/* DNS queries over TCP, see worker.c. */
#ifndef WORKER_H
#define WORKER_H

#include "bpf/abi.h"

/* release() drops the resources of the parent in the child processes */
void workers_init(int sock_info, void (*release)(void));
/* Serve a connection in a child process. The caller still owns the descriptor.
 */
void worker_start(int client, const struct ip *from,
		  const struct dns_query_src *query);

#endif
