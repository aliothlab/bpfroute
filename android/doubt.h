/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Whether it is the server that does not answer, or what is behind it: see
 * doubt.c.
 */
#ifndef DOUBT_H
#define DOUBT_H

#include <stdbool.h>

struct server_health;

/* By that table so many had no answer that it may be the server. */
bool server_doubted(const struct server_health *h);
/* It is, and that was tried. */
bool server_silent(const struct server_health *h);
/* In the daemon: tries it, if it was not a short while ago. What came of it is
 * in the table some seconds later.
 */
void server_try(void);

#endif
