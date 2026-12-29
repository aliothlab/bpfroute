/* SPDX-License-Identifier: GPL-2.0-or-later */
/* History of received salts and client addresses, kept longer than required for
 * replay protection. Only used for log messages, not to accept or reject
 * requests.
 */
#ifndef HISTORY_H
#define HISTORY_H

#include <stdbool.h>
#include <stdint.h>
#include <netinet/in.h>
#include "crypto.h"

struct server;

/* received: seen before, age_s seconds ago (first use of a salt, last use of an
 * address). Otherwise, it has not been seen for age_s seconds, and nothing is
 * known about the time before.
 */
struct past {
	bool received;
	uint32_t age_s;
};

/* Must be called before all other functions. */
void history_init(void);
/* Record a salt and return what is known about it. Only for authenticated
 * requests, otherwise forged ones could displace the real salts.
 */
struct past history_add(const uint8_t salt[SALT]);
/* The same for a client address that used the key of server s. */
struct past history_address(const struct server *s, const struct in6_addr *a);
/* Undo the last call of history_address(). */
void history_drop_address(void);

#endif
