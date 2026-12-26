/* SPDX-License-Identifier: GPL-2.0-only */
/* Which domain an address was last answered for, and to whom: see records.c. */
#ifndef RECORDS_H
#define RECORDS_H

#include <stdbool.h>
#include "bpf/abi.h"

struct record_maps {
	int process, program, lan, flushes;
};

void records_init(const struct record_maps *maps);
bool records_put(const struct dns_query_src *query, const struct ip *ip,
		 __u64 bits, const char *name);
void records_carry(const struct record_maps *from);

#endif
