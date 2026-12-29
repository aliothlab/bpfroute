/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Addresses of the servers: from the configuration, from the parent process, or
 * resolved by name.
 */
#ifndef WHERE_H
#define WHERE_H

#include <stdbool.h>
#include <netinet/in.h>
#include "conf.h"

/* A connection waiting for an address. */
struct waiter {
	struct waiter *next;
	void (*ready)(struct waiter *w);
};

void where_init(void);
/* Set the function to call when the address of a server changes. */
void where_notify(void (*moved)(const struct client *c));
/* Set the address. If it is zero, the client resolves the name. */
void where_told(struct client *c, const struct in6_addr *addr);
bool where_known(const struct client *c);
/* Resolve the name, unless this is already in progress. w may be NULL.
 * Otherwise it is called when the lookup is finished, whether successful or
 * not, and must remain valid until then.
 */
void where_ask(const struct client *c, struct waiter *w);
/* Connect to the server, preferring IPv6 if there is a route. Returns false and
 * sets errno on failure.
 */
bool where_connect(const struct client *c, int fd, struct in6_addr *to);
/* Whether this is still an address of the server. */
bool where_holds(const struct client *c, const struct in6_addr *addr);

#endif
