/* SPDX-License-Identifier: GPL-2.0-only */
/* Which domains count for an address, and to whom: see records.c. */
#ifndef RECORDS_H
#define RECORDS_H

#include <stdbool.h>
#include "bpf/abi.h"

void records_init(int domains, int names, int flushes);
bool records_put(const struct dns_query_src *query, const struct ip *ip,
		 const char *name);

/* From any process: the name at this place, if it is one of this key's. */
bool record_name(int names, const struct domain_key *key, __u32 place,
		 struct asked_name *a);

#endif
