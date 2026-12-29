/* SPDX-License-Identifier: GPL-2.0-or-later */
/* REFUSAL(name, level, text): why something that arrived was not accepted.
 *
 * The level is that of a server. What a stranger can bring about is LOG_INFO,
 * what takes the key LOG_NOTICE; more is for faults of this host. A text states
 * what was found, not what caused it.
 *
 * No include guard: whoever includes this file defines what a line becomes, as
 * with include/linux/cgroup_subsys.h of the kernel, and it is undefined again at
 * the end.
 */
#ifndef REFUSAL
#define REFUSAL(name, level, text)
#endif

/* this host */
REFUSAL(NO_MEMORY, LOG_WARNING, "out of memory")
/* before the key is proven */
REFUSAL(TRUNCATED, LOG_INFO, "truncated header")
REFUSAL(NOT_AUTHENTIC, LOG_INFO, "authentication failed")
/* SIP022 3.1.3, 3.2.3: the header */
REFUSAL(HEADER_TYPE, LOG_NOTICE, "unexpected header type")
REFUSAL(HEADER_LENGTH, LOG_NOTICE, "invalid header length")
REFUSAL(HEADER_NOT_AUTHENTIC, LOG_NOTICE,
	"variable-length header authentication failed")
REFUSAL(NO_PADDING, LOG_NOTICE, "neither payload nor padding")
REFUSAL(ADDRESS, LOG_NOTICE, "invalid address")
/* SIP022 3.1.4, 3.2.4: replay protection */
REFUSAL(BEHIND, LOG_NOTICE, "timestamp is behind local clock")
REFUSAL(AHEAD, LOG_NOTICE, "timestamp is ahead of local clock")
REFUSAL(BEFORE_HISTORY, LOG_INFO, "timestamp predates replay history")
REFUSAL(SALT_USED, LOG_NOTICE, "salt already used")
REFUSAL(PACKET_ID, LOG_INFO, "packet ID already used or too old")
/* what it asks for */
REFUSAL(LOCAL_DESTINATION, LOG_INFO, "destination is an address of this host")
/* a response */
REFUSAL(UNSOLICITED, LOG_INFO, "response before request")
REFUSAL(OTHER_REQUEST, LOG_INFO, "response to another request")
REFUSAL(OTHER_SESSION, LOG_INFO, "unknown client session ID")
REFUSAL(SERVER_SESSIONS, LOG_INFO, "more than two server sessions")

#undef REFUSAL
