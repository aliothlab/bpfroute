/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The resolvers of the outbounds: see upstream.c. A question leaves through the
 * outbound whose resolver it goes to, whatever the rules say of this program.
 */
#ifndef UPSTREAM_H
#define UPSTREAM_H

#include <stdbool.h>
#include <stddef.h>
#include "bpf/abi.h"
#include "lib/loop.h"

/* How long a resolver has for its answer, in seconds. */
#define UPSTREAM_TIMEOUT 5

/* One that waits for its answer. Whoever asks has it in a structure of its own.
 */
struct question {
	struct watch src;
	struct timer timer;
	/* It waits no more. m: the answer, with the ID that the query had; n: 0 if
	 * there is none.
	 */
	void (*done)(struct question *q, __u8 *m, size_t n);
	char name[DNS_NAME];
	__u8 type[4]; /* and class */
	__u8 id[2]; /* of who asks */
	__u8 asked[2]; /* of what this process asks: RFC 5452 9.2 */
	__u8 out;
};

void upstream_init(int sock_info);
/* a child has that descriptor at another place */
void upstream_moved(int sock_info);
/* whether this outbound has resolvers; the rest is only for one that has */
bool upstream_any(__u8 out);
/* A resolver on this host, such as systemd-resolved, has a cache of its own
 * and knows better when to empty it: the network may have changed.
 */
bool upstream_caches(__u8 out);
/* Sends this message, whose question ends there; its ID becomes another one.
 * False if that could not be done, which is counted then.
 */
bool upstream_ask(struct question *q, __u8 out, __u8 *m, size_t n, size_t end);
/* for the child that serves one connection: over TCP, or -1 */
int upstream_connect(__u8 out);

#endif
