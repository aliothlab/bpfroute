/* SPDX-License-Identifier: GPL-2.0-or-later */
/* How a query reaches the relay and an answer who asked: what the programs of this
 * system note of a query, and what the kernel lets a socket do. What is asked
 * and answered is for dns.c.
 */
#ifndef RELAY_H
#define RELAY_H

#include <stdbool.h>
#include <stddef.h>
#include <netinet/in.h>
#include "bpf/abi.h"

/* local: where the answer comes from, the rest of it is what the programs say. to:
 * where the query was sent, and mark: with which mark, if they say that.
 */
struct asker {
	struct sockaddr_in6 client;
	struct sockaddr_in6 local;
	struct dns_query_src query;
	struct endpoint to;
	__u32 mark;
};

/* the tables of the programs that the relay needs */
void relay_init(int sockets, int queries);
/* The one that relay_bind() needs, in a child as well: there it has the number
 * fd; -1 is to ask only.
 */
int relay_needs(int fd);
/* the capabilities it needs, a bit for each */
__u32 relay_caps(void);

/* before the two sockets have a port, and when they listen */
bool relay_options(int udp, int tcp);
void relay_listening(int udp, int tcp);

/* One query, how long it is; 0 if it is none or nobody knows who asks. */
size_t relay_receive(int fd, struct asker *asker, __u8 *msg, size_t size);
/* the same for a connection, before its first query */
bool relay_accepted(int fd, struct asker *asker);

/* What there is to change in an answer before it goes; relay_answer() does it. */
void relay_prepare(__u8 *msg, size_t n);
void relay_answer(int fd, const struct asker *asker, __u8 *msg, size_t n);

/* This socket leaves through this outbound, whatever the rules say of this program.
 * False if it cannot, errno says why.
 */
bool relay_bind(int fd, __u8 out, const struct asker *asker);

#endif
