/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Which salts a server has received, for much longer than replay protection
 * needs them, and from which addresses its key was used. Nothing is accepted or
 * refused by this: it is what the log can say.
 */
#ifndef HISTORY_H
#define HISTORY_H

#include <stdbool.h>
#include <stdint.h>
#include <netinet/in.h>
#include "crypto.h"

struct server;

/* received: it was, age_s seconds ago, a salt for the first time and an address
 * for the last. Otherwise it was not within the last age_s seconds, and what was
 * before that is not known.
 */
struct past {
	bool received;
	uint32_t age_s;
};

/* From here on they are known. */
void history_init(void);
/* What is known about a salt, which is received now. Only for one that a tag
 * has authenticated: the others are whatever somebody makes up, and would push
 * the real ones out.
 */
struct past history_add(const uint8_t salt[SALT]);
/* The same about an address from which the key of s is used now. */
struct past history_address(const struct server *s, const struct in6_addr *a);
/* The address that was given last is not to be remembered. */
void history_drop_address(void);

#endif
