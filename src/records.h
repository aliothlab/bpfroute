/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Which domains count for an address, and to whom: see records.c. */
#ifndef RECORDS_H
#define RECORDS_H

#include <stdbool.h>
#include "bpf/abi.h"

/* not of this host: from a LAN host, or a device that came through an inbound */
static inline bool from_device(const struct dns_query_src *query)
{
	return query->ifindex || query->device;
}

/* the descriptors of the tables that maps.h has under these names */
struct record_maps {
	int domains;
	int records;
	int strings;
	int programs;
	int numbered;
	int flushes;
};

void records_init(const struct record_maps *maps);
/* Whether the address stood for other conditions; other: by which name. */
bool records_put(const struct dns_query_src *query, const struct ip *ip,
		 const char *name, char other[DNS_NAME]);

/* A record as a string. next: as in struct record; program: of no meaning if a
 * LAN host asked.
 */
struct asked {
	char name[DNS_NAME];
	struct program program;
	__u32 next;
};

/* From any process: the record at this place, if it is one of this key's. It
 * needs of the tables only records and strings.
 */
bool record_read(const struct record_maps *maps, const struct domain_key *key,
		 __u32 place, struct asked *a);

#endif
