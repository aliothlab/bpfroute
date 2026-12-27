/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Why something that arrived was not accepted: the reasons of the protocol,
 * SIP022, and the words for them.
 */
#ifndef REFUSAL_H
#define REFUSAL_H

#include <stdint.h>
#include <syslog.h>

/* The level is that of a server. What a stranger can bring about is LOG_INFO,
 * what takes the key LOG_NOTICE; more is for faults of this host. A text states
 * what was found, not what caused it.
 *
 * X(name, level, text)
 */
#define REFUSALS(X)                                                  \
	/* this host */                                              \
	X(NO_MEMORY, LOG_WARNING, "out of memory")                   \
	/* before the key is proven */                               \
	X(TRUNCATED, LOG_INFO, "truncated header")                   \
	X(NOT_AUTHENTIC, LOG_INFO, "authentication failed")          \
	/* SIP022 3.1.3, 3.2.3: the header */                        \
	X(HEADER_TYPE, LOG_NOTICE, "unexpected header type")         \
	X(HEADER_LENGTH, LOG_NOTICE, "invalid header length")        \
	X(HEADER_NOT_AUTHENTIC, LOG_NOTICE,                          \
	  "variable-length header authentication failed")            \
	X(NO_PADDING, LOG_NOTICE, "neither payload nor padding")     \
	X(ADDRESS, LOG_NOTICE, "invalid address")                    \
	/* SIP022 3.1.4, 3.2.4: replay protection */                 \
	X(BEHIND, LOG_NOTICE, "timestamp is behind local clock")     \
	X(AHEAD, LOG_NOTICE, "timestamp is ahead of local clock")    \
	X(BEFORE_HISTORY, LOG_INFO,                                  \
	  "timestamp predates replay history")                       \
	X(SALT_USED, LOG_NOTICE, "salt already used")                \
	X(PACKET_ID, LOG_INFO, "packet ID already used or too old")  \
	/* what it asks for */                                       \
	X(LOCAL_DESTINATION, LOG_INFO,                               \
	  "destination is an address of this host")                  \
	/* a response */                                             \
	X(UNSOLICITED, LOG_INFO, "response before request")          \
	X(OTHER_REQUEST, LOG_INFO, "response to another request")    \
	X(OTHER_SESSION, LOG_INFO, "unknown client session ID")      \
	X(SERVER_SESSIONS, LOG_INFO, "more than two server sessions")

enum refusal_reason {
	REFUSAL_NONE,
#define X(name, level, text) REFUSAL_##name,
	REFUSALS(X)
#undef X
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
