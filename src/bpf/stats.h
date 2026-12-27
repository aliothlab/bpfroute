/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What can go wrong and is counted: X(id, name, what). `bpfroute stat` shows the
 * name and what it counts, doc/stat.md says it in full. The programs count the
 * first, the daemon and the children of the relay the second.
 *
 * The tables that they are counted in outlive the daemon and have a fixed size.
 * A place in them keeps its meaning: a new one goes to the end of its list.
 */
#ifndef STATS_LIST_H
#define STATS_LIST_H

#define STAT_SLOTS 64

#define KERNEL_STATS(X)                                                        \
	X(INSERT_FAILED, "insert_failed", "entries a full table did not take") \
	X(NO_STORAGE, "no_storage",                                            \
	  "sockets left without storage of their own")                         \
	X(NO_FLOW, "no_flow", "packets of a connection not known")             \
	X(RP_FILTER, "rp_filter",                                              \
	  "packets from an address not routed that way")                       \
	X(MALFORMED, "malformed", "packets that cannot be parsed")             \
	X(FRAG_NO_FIRST, "frag_no_first", "fragments without their first")     \
	X(NO_PROXY, "no_proxy", "connections and datagrams without a proxy")   \
	X(NO_RULE, "no_rule", "datagrams the routing rule did not bring back") \
	X(OIF_DOWN, "oif_down", "connections by an interface that is not up")  \
	X(OIF_WRONG, "oif_wrong", "packets on their way to another interface") \
	X(QUERY_DROPPED, "query_dropped",                                      \
	  "DNS queries that could not be redirected")                          \
	X(BIND_LOST, "bind_lost", "new listeners the daemon was not told of")  \
	X(EVENT_LOST, "event_lost", "connection events the monitor did not get")

#define RELAY_STATS(X)                                                       \
	X(ANSWER_LOST, "answer_lost", "DNS answers the monitor did not get") \
	X(RELAY_UNKNOWN, "relay_unknown",                                    \
	  "DNS queries from a client not known")                             \
	X(RELAY_BUSY, "relay_busy",                                          \
	  "DNS queries over the limit of pending ones")                      \
	X(RELAY_FAILED, "relay_failed",                                      \
	  "DNS queries that did not reach a resolver")                       \
	X(RELAY_TIMEOUT, "relay_timeout",                                    \
	  "DNS queries no resolver answered in time")                        \
	X(DOMAIN_CONFLICT, "domain_conflict",                                \
	  "answers with an address of another domain")

enum {
#define X(id, name, what) STAT_##id,
	KERNEL_STATS(X) STAT_RELAY,
	STAT_BEFORE_RELAY = STAT_RELAY - 1,
	RELAY_STATS(X) STAT_MAX
#undef X
};

_Static_assert(STAT_RELAY <= STAT_SLOTS, "more counters than places");
_Static_assert(STAT_MAX - STAT_RELAY <= STAT_SLOTS,
	       "more counters than places");

#endif
