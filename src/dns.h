/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The relay for DNS queries: see dns.c. */
#ifndef DNS_H
#define DNS_H

#include <linux/types.h>

/* Listens, on the port that it had before if that is not 0; returns the port. After
 * relay_init(). flushes: the descriptor of the table of this name. release: what a
 * child gives back before it reads anything.
 */
__u16 dns_start(__u16 before, int flushes, void (*release)(void));
/* The programs are attached, that keep others from using this. */
void dns_share_port(void);

#endif
