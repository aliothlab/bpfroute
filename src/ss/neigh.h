/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef NEIGH_H
#define NEIGH_H

#include <stdbool.h>
#include <netinet/in.h>

void neigh_init(void);
/* MAC address of a directly connected device, which stays the same when its IP
 * address changes. Returns false if the device is behind a router or the link
 * has no MAC addresses.
 */
bool neigh_get(const struct sockaddr_in6 *a, uint8_t mac[6]);

#endif
