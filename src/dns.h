/* SPDX-License-Identifier: GPL-2.0-or-later */
/* DNS relay, see dns.c. */
#ifndef DNS_H
#define DNS_H

/* descriptors of the maps of the same names in maps.h */
struct dns_maps {
	int sock_info;
	int dns_query_src;
	int flushes;
	int proxy_socks;
};

/* release() is called in child processes to drop what they do not need. */
void dns_start(const struct dns_maps *maps, void (*release)(void));

#endif
