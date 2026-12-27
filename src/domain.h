/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Which conditions a domain meets. A configuration can name millions of domains,
 * so they are packed, and looked up without being unpacked.
 */
#ifndef DOMAIN_H
#define DOMAIN_H

#include "conf.h"

struct domain_name {
	char *name;
	__u64 bits;
};

/* Puts these into the configuration. The names are turned round on the way. */
void domain_pack(struct conf *c, struct domain_name *names, size_t count);
/* every condition that names the domain or one it lies under */
__u64 domain_bits(const struct conf *c, const char *name);

#endif
