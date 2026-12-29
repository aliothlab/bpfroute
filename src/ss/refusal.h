/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Why something that arrived was not accepted: the reasons of the protocol,
 * SIP022, and the words for them.
 */
#ifndef REFUSAL_H
#define REFUSAL_H

#include <stdint.h>

enum refusal_reason {
	REFUSAL_NONE,
#define REFUSAL(name, ...) REFUSAL_##name,
#include "refusal_list.h"
	REFUSAL_MAX
};

/* by: how many seconds a timestamp is off, 0 if it is not about one */
struct refusal {
	enum refusal_reason reason;
	uint64_t by;
};

#define REFUSED(name) ((struct refusal){ .reason = REFUSAL_##name })
#define ACCEPTED ((struct refusal){ .reason = REFUSAL_NONE })

#define REFUSAL_TEXT 96
int refusal_level(struct refusal why);
const char *refusal_str(struct refusal why, char text[REFUSAL_TEXT]);

#endif
