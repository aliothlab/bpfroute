/* SPDX-License-Identifier: GPL-2.0-or-later */
/* DNS records, which associate addresses with names for each client. See
 * records.c.
 */
#ifndef RECORDS_H
#define RECORDS_H

#include <stdbool.h>
#include "bpf/abi.h"

/* the query came from a LAN host or from a device behind an inbound */
static inline bool from_device(const struct dns_query_src *query)
{
	return query->ifindex || query->device;
}

/* descriptors of the maps of the same names in maps.h */
struct record_maps {
	int domains;
	int records;
	int strings;
	int programs;
	int numbered;
	int flushes;
};

void records_init(const struct record_maps *maps);
/* Returns whether the address previously had other conditions; other is set to
 * the name responsible.
 */
bool records_put(const struct dns_query_src *query, const struct ip *ip,
		 const char *name, char other[DNS_NAME]);

/* A record with its strings. next: see struct record. program is not set for
 * LAN hosts.
 */
struct asked {
	char name[DNS_NAME];
	struct program program;
	__u32 next;
};

/* Read the record at an index if it belongs to the key. Can be used by any
 * process; only requires the records and strings maps.
 */
bool record_read(const struct record_maps *maps, const struct domain_key *key,
		 __u32 place, struct asked *a);

#endif
