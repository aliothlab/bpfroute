/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Receiving queries, identifying the client and sending responses, which
 * depends on the programs of the platform. The queries themselves are processed
 * in dns.c.
 */
#ifndef RELAY_H
#define RELAY_H

#include <stdbool.h>
#include <stddef.h>
#include <netinet/in.h>
#include "bpf/abi.h"

/* local: source address of the response. to and mark: original destination and
 * mark of the query, if known.
 */
struct asker {
	struct sockaddr_in6 client;
	struct sockaddr_in6 local;
	struct dns_query_src query;
	struct endpoint to;
	__u32 mark;
};

/* maps used by the relay */
void relay_init(int sockets, int queries);
/* Descriptor used by relay_bind(). A child process sets the new descriptor with
 * fd, or passes -1 to get the current one.
 */
int relay_needs(int fd);
/* required capabilities, as a bit mask */
__u32 relay_caps(void);

/* call before binding the sockets, and after they are listening */
bool relay_options(int udp, int tcp);
void relay_listening(int udp, int tcp);

/* Receive a query. Returns its length, or 0 if it is invalid or the client is
 * unknown.
 */
size_t relay_receive(int fd, struct asker *asker, __u8 *msg, size_t size);
/* identify the client of a new connection */
bool relay_accepted(int fd, struct asker *asker);

/* Modify a response before sending it. Called by relay_answer() for UDP. */
void relay_prepare(__u8 *msg, size_t n);
void relay_answer(int fd, const struct asker *asker, __u8 *msg, size_t n);

/* Send all traffic of a socket through an outbound, regardless of the rules. On
 * failure, returns false and sets errno.
 */
bool relay_bind(int fd, __u8 out, const struct asker *asker);

#endif
