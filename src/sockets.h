/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Iterators over existing sockets, and wakeups from the programs. */
#ifndef SOCKETS_H
#define SOCKETS_H

#include <stdbool.h>

/* Identify all existing sockets and register those of the proxies. */
void sockets_find(void);
/* Report all listening sockets to the monitor. */
bool sockets_tell_listeners(void);
/* Handle wakeups: sockets bound by a proxy, full maps, and flows that changed
 * their outbound.
 */
void sockets_watch(void);
/* close the descriptors in a child process */
void sockets_release(void);

#endif
