/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Tests whether the server or its destinations do not respond, see doubt.c. */
#ifndef DOUBT_H
#define DOUBT_H

#include <stdbool.h>

struct server_health;

/* Whether there are enough connections without a response to suspect the
 * server.
 */
bool server_doubted(const struct server_health *h);
/* Whether the server failed the test as well. */
bool server_silent(const struct server_health *h);
/* Test the server, unless that was done recently. Called in the daemon. The
 * result is written to the map after some seconds.
 */
void server_try(void);

#endif
