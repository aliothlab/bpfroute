/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Matching of domain names. As lists may contain millions of names, they are
 * compressed and searched without decompression.
 */
#ifndef DOMAIN_H
#define DOMAIN_H

#include "conf.h"

struct domain_name {
	char *name;
	__u64 bits;
};

/* Store the names in the configuration. Reverses them in place. */
void domain_pack(struct conf *c, struct domain_name *names, size_t count);
/* conditions that contain the name or one of its parent domains */
__u64 domain_bits(const struct conf *c, const char *name);

#endif
