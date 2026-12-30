/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The interfaces and the addresses of this host: see net.c. */
#ifndef NET_H
#define NET_H

/* Handle future changes, and restore what is removed by others. */
void net_watch(void);
/* read the current addresses, and attach the programs to existing interfaces */
void net_addrs(void);
void net_links(void);

#endif
