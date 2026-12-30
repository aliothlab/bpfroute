/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Uplinks and addresses of this device, see net.c. */
#ifndef NET_H
#define NET_H

#include <stdbool.h>
#include <linux/types.h>

/* Monitor interfaces and addresses. changed is called when the programs were
 * attached to another interface or addresses have changed.
 */
void net_watch(void (*changed)(void));
/* read the current state */
void net_read(void);
/* Add or remove the route that delivers redirected packets with a link-local
 * destination on this interface.
 */
void net_take_link_local(__u32 index, bool take);

#endif
