/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Existing connections, and the listening sockets of the client. See
 * connections.c.
 */
#ifndef CONNECTIONS_H
#define CONNECTIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <linux/types.h>

/* Call after loading the iterators. connections_settle() has no effect before.
 */
void connections_start(void);
/* Close connections whose routing would be different with the current rules, and
 * connected UDP sockets that are rejected now.
 */
void connections_settle(void);
/* Apply changed conditions of some apps after the maps have been updated: TCP
 * connections with a different outbound and rejected UDP sockets are closed, and
 * other UDP flows are routed again. all: uid is an app ID and stands for all users.
 */
struct changed_app {
	__u32 uid;
	bool all;
};

void connections_apps_changed(const struct changed_app *apps, size_t n);
/* Call after starting the client. Registers its listening sockets as soon as
 * they exist.
 */
void connections_client(void);
/* Close all proxied connections, using the pinned program. Can be called from
 * any process.
 */
void connections_end_proxied(void);
/* Update the map health from the current connections to the servers. Can be
 * called from any process.
 */
void connections_ask_servers(void);
/* Call each() with the cookie of every open TCP connection that has been
 * routed. Can be called from any process.
 */
void connections_each_open(void (*each)(void *ctx, __u64 cookie), void *ctx);

#endif
