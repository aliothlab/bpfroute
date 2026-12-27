/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The sockets that iterators go through, and what the programs wake the daemon
 * for.
 */
#ifndef SOCKETS_H
#define SOCKETS_H

#include <stdbool.h>

/* The sockets that were there before these programs get their identity, the
 * proxies' are registered.
 */
void sockets_find(void);
/* The monitor hears of every socket that listens. */
bool sockets_tell_listeners(void);
/* The sockets that proxies bind from now on, and tables that are full. */
void sockets_watch(void);
/* what a child has of this is given back */
void sockets_release(void);

#endif
