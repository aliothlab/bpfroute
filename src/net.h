/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The interfaces and the addresses of this host: see net.c. */
#ifndef NET_H
#define NET_H

/* From now on what changes is seen to, and what others remove is restored. */
void net_watch(void);
/* what is there now: the addresses, and the interfaces with the programs on them */
void net_addrs(void);
void net_links(void);

#endif
