/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Where the servers of the clients are: what the configuration says, or the
 * process that has started this one, or else the resolvers.
 */
#ifndef WHERE_H
#define WHERE_H

#include <stdbool.h>
#include <netinet/in.h>
#include "conf.h"

/* Someone who needs an address before anything else. */
struct waiter {
	struct waiter *next;
	void (*ready)(struct waiter *w);
};

void where_init(void);
/* What to call when the server of a client has another address. */
void where_notify(void (*moved)(const struct client *c));
/* An address of zeros: it is for the client to ask. */
void where_told(struct client *c, const struct in6_addr *addr);
bool where_known(const struct client *c);
/* Asks unless that is being done. w may be NULL, or is ready once an answer is
 * there, or none has come: it has to be there until then.
 */
void where_ask(const struct client *c, struct waiter *w);
/* To the server, by IPv6 if there is a way. False and errno if there is none. */
bool where_connect(const struct client *c, int fd, struct in6_addr *to);
/* Whether the server still has this address. */
bool where_holds(const struct client *c, const struct in6_addr *addr);

#endif
