/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef GEOIP_H
#define GEOIP_H

#include <stdbool.h>

struct ip;

/* Empty strings are unknown. */
struct geo {
	char org[80], asn[16], cc[8];
};

/* Open the database, or open it again if the file was replaced. Sets errno and
 * returns false if it cannot be used.
 */
bool geoip_open(const char *path);
/* Returns false if nothing is known about the address. */
bool geoip_find(const struct ip *ip, struct geo *g);

#endif
