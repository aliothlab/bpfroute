/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The sockets that were there before the programs could decide, and those of the
 * client: see connections.c.
 */
#ifndef CONNECTIONS_H
#define CONNECTIONS_H

/* The programs that go through the sockets are there; from now on settling does
 * something.
 */
void connections_start(void);
/* A connection that by the rules would leave otherwise than it does ends. */
void connections_settle(void);
/* The client was started: what it listens on is given to the programs as soon as
 * it does.
 */
void connections_client(void);
/* From any process: ends what goes through a proxy, by the pinned program. */
void connections_end_proxied(void);

#endif
