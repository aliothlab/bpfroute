/* SPDX-License-Identifier: GPL-2.0-or-later */
/* REFUSAL(name, level, text): reasons for rejecting a request, response or
 * packet.
 *
 * The level applies to servers: LOG_INFO for anything that can be triggered
 * without the key, LOG_NOTICE for anything that requires it, and higher levels
 * for problems of this host. The text describes what was detected, not the
 * possible cause.
 *
 * There is no include guard: like include/linux/cgroup_subsys.h in the kernel,
 * the including file defines the macro, and it is undefined at the end.
 */
#ifndef REFUSAL
#define REFUSAL(name, level, text)
#endif

/* local errors */
REFUSAL(NO_MEMORY, LOG_WARNING, "out of memory")
/* before authentication */
REFUSAL(TRUNCATED, LOG_INFO, "truncated header")
REFUSAL(NOT_AUTHENTIC, LOG_INFO, "authentication failed")
/* header, SIP022 3.1.3 and 3.2.3 */
REFUSAL(HEADER_TYPE, LOG_NOTICE, "unexpected header type")
REFUSAL(HEADER_LENGTH, LOG_NOTICE, "invalid header length")
REFUSAL(HEADER_NOT_AUTHENTIC, LOG_NOTICE,
	"variable-length header authentication failed")
REFUSAL(NO_PADDING, LOG_NOTICE, "neither payload nor padding")
REFUSAL(ADDRESS, LOG_NOTICE, "invalid address")
/* replay protection, SIP022 3.1.4 and 3.2.4 */
REFUSAL(BEHIND, LOG_NOTICE, "timestamp is behind local clock")
REFUSAL(AHEAD, LOG_NOTICE, "timestamp is ahead of local clock")
REFUSAL(BEFORE_HISTORY, LOG_INFO, "timestamp predates replay history")
REFUSAL(SALT_USED, LOG_NOTICE, "salt already used")
REFUSAL(PACKET_ID, LOG_INFO, "packet ID already used or too old")
/* destination */
REFUSAL(LOCAL_DESTINATION, LOG_INFO, "destination is an address of this host")
/* responses */
REFUSAL(UNSOLICITED, LOG_INFO, "response before request")
REFUSAL(OTHER_REQUEST, LOG_INFO, "response to another request")
REFUSAL(OTHER_SESSION, LOG_INFO, "unknown client session ID")
REFUSAL(SERVER_SESSIONS, LOG_INFO, "more than two server sessions")

#undef REFUSAL
