/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Resolvers of the outbounds, see upstream.c. Queries use the outbound that the
 * resolver belongs to, regardless of the rules.
 */
#ifndef UPSTREAM_H
#define UPSTREAM_H

#include <stdbool.h>
#include <stddef.h>
#include "relay.h"
#include "bpf/abi.h"
#include "lib/loop.h"

/* timeout of a query in seconds */
#define UPSTREAM_TIMEOUT 5

/* What came of asking a resolver, by its place in the configuration, or 0 if it is
 * the one that the query was sent to. error: 0 if it has answered, ETIMEDOUT if it
 * has not.
 */
struct outcome {
	__u8 out;
	__u8 at;
	int error;
};

/* A pending query, embedded in a structure of the caller. */
struct question {
	struct watch src;
	struct timer timer;
	/* Called on completion. m is the response with the original ID, n is 0
	 * on failure.
	 */
	void (*done)(struct question *q, __u8 *m, size_t n);
	char name[DNS_NAME];
	__u8 type[4]; /* and class */
	__u8 id[2]; /* ID used by the client */
	__u8 asked[2]; /* random ID used for the query, RFC 5452 9.2 */
	__u8 out;
	__u8 at;
};

void upstream_init(void);
/* whether the outbound has resolvers; required by all functions below */
bool upstream_any(__u8 out);
/* A resolver on this host, such as systemd-resolved, has its own cache and
 * clears it when the network changes.
 */
bool upstream_caches(__u8 out, const struct asker *asker);
/* Sends this message, whose question ends there, through q->out; its ID becomes
 * another one. False if that could not be done, which is counted then.
 */
bool upstream_ask(struct question *q, const struct asker *asker, __u8 *m,
		  size_t n, size_t end);
/* Connect to a resolver over TCP, for the child processes that serve a single
 * connection. o is set to the resolver used. tell is called for each resolver
 * that could not be reached. Returns -1 if there is none.
 */
int upstream_connect(__u8 out, const struct asker *asker, struct outcome *o,
		     void (*tell)(const struct outcome *o));
/* Process a result reported by a child process. Returns false if it is invalid.
 */
bool upstream_told(const struct outcome *o);

#endif
