/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Addresses of this host in the map local_addrs, see addrs.c. */
#ifndef ADDRS_H
#define ADDRS_H

#include <stdbool.h>
#include <linux/netlink.h>
#include "bpf/abi.h"

/* Read all current addresses, passing each message to each(), which must call
 * addrs_note(). Addresses that are gone are removed from the map.
 */
void addrs_read(void (*each)(struct nlmsghdr *h));
/* Handle an RTM_NEWADDR message. Sets ip to the address. Returns false if it is
 * not a usable local address.
 */
bool addrs_note(struct nlmsghdr *h, struct ip *ip);

#endif
