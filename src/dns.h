/* SPDX-License-Identifier: GPL-2.0-or-later */
/* DNS relay, see dns.c. */
#ifndef DNS_H
#define DNS_H

#include <linux/types.h>

/* Start the relay on port before, or on any port if it is 0. Returns the port.
 * sock_info, dns_query_src and flushes are descriptors of the maps of the same
 * name. release() is called in child processes to drop what they do not need.
 */
__u16 dns_start(__u16 before, int sock_info, int dns_query_src, int flushes,
		void (*release)(void));
/* Call after the programs are attached, see dns.c. */
void dns_share_port(void);

#endif
