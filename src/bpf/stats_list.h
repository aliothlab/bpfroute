/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Error counters. The name and a short description are printed by `bpfroute
 * stat`; doc/stat.md describes them in detail. KERNEL_STAT() counters are
 * updated by the programs, RELAY_STAT() counters by the daemon and the relay
 * processes.
 *
 * The counters are kept in fixed-size maps that outlive the daemon, so existing
 * entries must not move. Add new ones at the end of each list.
 *
 * There is no include guard: like include/linux/cgroup_subsys.h in the kernel,
 * the including file defines the macros, and they are undefined at the end.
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
