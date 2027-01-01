/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Process of the DNS relay, see relay.c. */
#ifndef RELAY_H
#define RELAY_H

#include "rawip.h"
#include "records.h"
#include "lib/compiler.h"

/* Descriptors used by the relay: the sockets that receive queries, those that
 * send responses from the address of the server, and maps of the same names as
 * in maps.h. notes: for reports to the monitor, or -1. parent: receives a byte
 * when the relay is ready, and is closed when the daemon ends.
 */
struct relay_fds {
	int udp, tcp;
	struct rawip answers;
	int parent, notes;
	int sock_info, dns_query_src;
	struct record_maps records;
	int outbounds, proxy_socks, exits;
};

void __noreturn relay_run(const struct relay_fds *fds);

#endif
