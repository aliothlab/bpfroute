/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The relay for DNS queries: see dns.c. */
#ifndef DNS_H
#define DNS_H

#include <linux/types.h>

/* Listens, on the port that it had before if that is not 0; returns the port. The
 * others are the descriptors of the tables of these names, and what a child gives
 * back before it reads anything.
 */
__u16 dns_start(__u16 before, int sock_info, int dns_query_src, int flushes,
		void (*release)(void));
/* The programs are attached, that keep others from using this. */
void dns_share_port(void);

#endif
