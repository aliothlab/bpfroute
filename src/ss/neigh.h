/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef NEIGH_H
#define NEIGH_H

#include <stdbool.h>
#include <netinet/in.h>

void neigh_init(void);
/* The hardware address of a device that is on a link of this machine, which it
 * keeps when its IP address changes. False if it is behind a router, or on a
 * link that has no such addresses.
 */
bool neigh_get(const struct sockaddr_in6 *a, uint8_t mac[6]);

#endif
