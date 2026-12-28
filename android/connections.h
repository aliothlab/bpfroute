/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The sockets that were there before the programs could decide, and those of the
 * client: see connections.c.
 */
#ifndef CONNECTIONS_H
#define CONNECTIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <linux/types.h>

/* The programs that go through the sockets are there; from now on settling does
 * something.
 */
void connections_start(void);
/* A connection that by the rules would leave otherwise than it does ends. */
void connections_settle(void);
/* Some apps meet other conditions than before, the tables have it: of theirs what
 * would leave otherwise now ends, or goes on otherwise if it is UDP. all: the number
 * is without the user's, and means the app of each.
 */
struct changed_app {
	__u32 uid;
	bool all;
};
void connections_apps_changed(const struct changed_app *apps, size_t n);
/* The client was started: what it listens on is given to the programs as soon as
 * it does.
 */
void connections_client(void);
/* From any process: ends what goes through a proxy, by the pinned program. */
void connections_end_proxied(void);
/* From any process: what is so of the connections to a server now is noted in the
 * table health.
 */
void connections_ask_servers(void);
/* Whether the server does not answer, by that table. */
struct server_health;
bool connections_silent(const struct server_health *h);
/* From any process: the cookie of each TCP connection that is open and was judged. */
void connections_each_open(void (*each)(void *ctx, __u64 cookie), void *ctx);

#endif
