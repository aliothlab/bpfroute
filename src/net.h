/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Interfaces, addresses and policy routing of this host, see net.c. The
 * functions are listed in the order in which the daemon calls them.
 */
#ifndef NET_H
#define NET_H

#include "state.h"

/* Publish the addresses, set up the policy routing and keep both up to date.
 * Nothing that belongs to before is removed, because its programs are still
 * attached.
 */
void net_start(const struct routing *now, const struct routing *before);
/* remove the remains of a start that failed before attaching the programs */
void net_forget(const struct routing *gone);
/* attach the programs to the interfaces, including those added later */
void net_attach(void);
/* The previous programs are detached. Removes their policy routing and closes
 * the sockets using their marks.
 */
void net_replaced(void);
/* Remove the policy routing. Connections that depend on it are closed while the
 * programs still block their traffic.
 */
void net_stop(const struct routing *now, const struct routing *before);

#endif
