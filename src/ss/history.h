/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Which salts a server has received, for much longer than replay protection
 * needs them. Nothing is accepted or refused by this: it is what the log can say
 * about a request that is refused.
 */
#ifndef HISTORY_H
#define HISTORY_H

#include <stdbool.h>
#include <stdint.h>
#include "crypto.h"

/* received: it was, for the first time age_s seconds ago. Otherwise it was not
 * within the last age_s seconds, and what was before that is not known.
 */
struct past {
	bool received;
	uint32_t age_s;
};

/* From here on salts are known. */
void history_init(void);
/* What is known about a salt, which is received now. Only for one that a tag
 * has authenticated: the others are whatever somebody makes up, and would push
 * the real ones out.
 */
struct past history_add(const uint8_t salt[SALT]);

#endif
