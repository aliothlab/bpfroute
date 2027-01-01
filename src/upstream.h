/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Resolvers of the outbounds, see upstream.c. Queries use the outbound that the
 * resolver belongs to, regardless of the rules.
 */
#ifndef UPSTREAM_H
#define UPSTREAM_H

#include <stdbool.h>
#include <stddef.h>
#include "bpf/abi.h"
#include "lib/loop.h"

/* timeout of a query in seconds */
#define UPSTREAM_TIMEOUT 5

/* A pending query, embedded in a structure of the caller, which sets frame and
 * done.
 */
struct question {
	struct watch src;
	struct timer timer;
	/* The query and its response, if sent over TCP. Otherwise NULL. */
	struct frame *frame;
	/* Called on completion. m is the response with the original ID, n is 0
	 * on failure.
	 */
	void (*done)(struct question *q, __u8 *m, size_t n);
	char name[DNS_NAME];
	__u8 type[4]; /* and class */
	__u8 id[2]; /* ID used by the client */
	__u8 asked[2]; /* random ID used for the query, RFC 5452 9.2 */
	__u8 out;
	__u8 at; /* index of the resolver in the configuration */
	__u8 left; /* number of resolvers to try */
	bool sent;
};

void upstream_init(int sock_info);
/* whether the outbound has resolvers; required by all functions below */
bool upstream_any(__u8 out);
/* A resolver on this host, such as systemd-resolved, has its own cache and
 * clears it when the network changes.
 */
bool upstream_caches(__u8 out);
/* Send a query whose question ends at end. Its ID is replaced. Returns false
 * and updates the counters on failure; done() is not called in that case.
 */
bool upstream_ask(struct question *q, __u8 out, __u8 *m, size_t n, size_t end);
#endif
