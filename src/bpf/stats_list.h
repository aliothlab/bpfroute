/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What can go wrong and is counted. `bpfroute stat` shows the name and what it
 * counts, doc/stat.md says it in full. KERNEL_STAT() is counted by the programs,
 * RELAY_STAT() by the daemon and the children of the relay.
 *
 * The tables that they are counted in outlive the daemon and have a fixed size.
 * A place in them keeps its meaning: a new one goes to the end of its list.
 *
 * No include guard: whoever includes this file defines what a line becomes, as
 * with include/linux/cgroup_subsys.h of the kernel, and it is undefined again at
 * the end.
 */
#ifndef KERNEL_STAT
#define KERNEL_STAT(id, name, what)
#endif
#ifndef RELAY_STAT
#define RELAY_STAT(id, name, what)
#endif

KERNEL_STAT(INSERT_FAILED, "insert_failed", "entries a full table did not take")
KERNEL_STAT(NO_STORAGE, "no_storage",
	    "sockets left without storage of their own")
KERNEL_STAT(NO_FLOW, "no_flow", "packets of a connection not known")
KERNEL_STAT(RP_FILTER, "rp_filter",
	    "packets from an address not routed that way")
KERNEL_STAT(MALFORMED, "malformed", "packets that cannot be parsed")
KERNEL_STAT(FRAG_NO_FIRST, "frag_no_first", "fragments without their first")
KERNEL_STAT(NO_PROXY, "no_proxy", "connections and datagrams without a proxy")
KERNEL_STAT(NO_RULE, "no_rule", "datagrams the routing rule did not bring back")
KERNEL_STAT(OIF_DOWN, "oif_down", "connections by an interface that is not up")
KERNEL_STAT(OIF_WRONG, "oif_wrong", "packets on their way to another interface")
KERNEL_STAT(QUERY_DROPPED, "query_dropped",
	    "DNS queries that could not be redirected")
KERNEL_STAT(BIND_LOST, "bind_lost", "new listeners the daemon was not told of")
KERNEL_STAT(EVENT_LOST, "event_lost",
	    "connection events the monitor did not get")

RELAY_STAT(ANSWER_LOST, "answer_lost", "DNS answers the monitor did not get")
RELAY_STAT(RELAY_UNKNOWN, "relay_unknown",
	   "DNS queries from a client not known")
RELAY_STAT(RELAY_BUSY, "relay_busy",
	   "DNS queries over the limit of pending ones")
RELAY_STAT(RELAY_FAILED, "relay_failed",
	   "DNS queries that did not reach a resolver")
RELAY_STAT(RELAY_TIMEOUT, "relay_timeout",
	   "DNS queries no resolver answered in time")
RELAY_STAT(DOMAIN_CONFLICT, "domain_conflict",
	   "answers with an address of another domain")

#undef KERNEL_STAT
#undef RELAY_STAT
