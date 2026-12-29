/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The interfaces to the network, and the addresses of this device: see net.c.
 */
#ifndef NET_H
#define NET_H

#include <stdbool.h>
#include <linux/types.h>

/* changed: another interface has the programs, or addresses came or went. From
 * now on what changes is seen to.
 */
void net_watch(void (*changed)(void));
/* what is there now */
void net_read(void);
/* What was sent to a link-local address and comes back from this interface is
 * taken here, or not any more.
 */
void net_take_link_local(__u32 index, bool take);

#endif
