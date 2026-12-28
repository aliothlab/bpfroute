/* SPDX-License-Identifier: GPL-2.0-or-later */
/* This host's addresses, in the table local_addrs: see addrs.c. */
#ifndef ADDRS_H
#define ADDRS_H

#include <stdbool.h>
#include <linux/netlink.h>
#include "bpf/abi.h"

/* All there are now, each of which goes to addrs_note(); what is not among them is
 * no longer in the table.
 */
void addrs_read(void (*each)(struct nlmsghdr *h));
/* One that rtnetlink tells of by RTM_NEWADDR. ip: which it is; false if it is none
 * that this host has now.
 */
bool addrs_note(struct nlmsghdr *h, struct ip *ip);

#endif
