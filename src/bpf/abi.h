/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef ABI_H
#define ABI_H

#include <linux/types.h>
#include <linux/bpf.h>
#include "nh.h"

#define ABI 12

#define LOOPBACK_IFINDEX 1

#define OUT_MAX 32
#define OUT_NAME 32
#define OUT_REJECT 0xfe
#define OUT_LOCAL 0xff

#define ATOM_MAX 64
#define RULE_MAX 256
#define PROC_NAME 64
#define UNIT_NAME 256
#define CGROUP_PATH 1024
#define CGROUPS_MAX 65536
#define UNIX_PATH 108

/* how a marked packet leaves an interface: behind an Ethernet header or not */
enum { ARMED_ETHER = 1, ARMED_IP };
enum { SOCK_UNSET, SOCK_HERE, SOCK_ELSEWHERE };
enum { FLOW_DECIDED, FLOW_NAT, FLOW_INBOUND };
/* a TCP flow of a guest: who has finished sending; a reset is both */
enum { FLOW_GUEST_DONE = 1, FLOW_PEER_DONE = 2, FLOW_OVER = 3 };
enum { DNS_PASS, DNS_HIJACK, DNS_REJECT };

/* seconds without a packet after which a UDP flow is decided afresh */
#define UDP_IDLE 120

/* in a page: look the address up among the longer prefixes */
#define CLASS_SPLIT 255

struct ip {
	__u32 a[4];
};

struct endpoint {
	struct ip ip;
	__be16 port;
	__u16 pad;
};

/* A rule holds when every condition in need is true; out is an outbound, or
 * for the rules of the dns section DNS_PASS, DNS_HIJACK or DNS_REJECT.
 */
struct rule {
	__u64 need;
	__u8 out;
	__u8 pad[7];
};

/* What is known of a socket. connect() and sendmsg() write it with the socket
 * locked; a packet on its way out reads it without the lock, so nothing a
 * later call may change decides over a packet of an earlier one. That goes for
 * bits too, the conditions of the configuration config: a packet works them
 * out again.
 *
 * peer: where connect() was asked to go, while redirected or relayed says that
 * it was sent elsewhere. asked: where the last query that was taken over was
 * going, by connect() or by sendmsg(). relay: where the queries went instead.
 */
struct sock_info {
	__u64 bits;
	__u64 cgroup;
	__u32 uid;
	__u32 gid;
	__u32 config;
	__u32 pid;
	__u8 kind;
	__u8 forced;
	__u8 connecting;
	__u8 redirected;
	__u8 relayed;
	__u8 hijacked;
	__u8 out;
	__u8 watched;
	__u8 subflow;
	__u8 pad[7];
	struct endpoint peer;
	struct endpoint asked;
	struct endpoint relay;
	char proc[PROC_NAME];
};

/* gen changes when the place in the list is given to another outbound: what
 * was noted with another gen means the one before.
 */
struct outbound {
	__u16 port;
	__u8 owned;
	__u8 pad;
	__u32 owner;
	__u32 gen;
};

/* A value that the daemon alone writes begins with this: see publish.h. */
struct published {
	struct bpf_spin_lock lock;
	__u32 pad;
};

#define PUBLISHED(type)                \
	struct {                       \
		struct published head; \
		type data;             \
	}

/* A value that the programs write. What is noted has an id, that of the write,
 * and beside it is the key that it is noted for: see entry.h.
 */
#define ENTRY(type, key_type) \
	struct {              \
		type data;    \
		key_type key; \
	}

struct dev_addrs {
	struct ip v4;
	struct ip v6;
};

/* the conditions that hold for a cgroup */
struct held {
	__u64 bits;
	__u64 id;
};

struct mac {
	__u8 a[6];
	__u16 pad;
};

struct asked_at {
	struct ip peer;
	__be16 peer_port;
	__be16 port;
};

struct own_addr {
	struct ip ip;
	__u64 id;
};

/* An address and who was answered with it: in host_domains a cgroup, or 0 for
 * whoever of this host was the last; in lan_domains the MAC of a guest.
 */
struct domain_key {
	struct ip ip;
	__u64 who;
};

/* The conditions of route that name the domain the address was last answered
 * for, none if none does. carried: noted under another configuration. csum:
 * the sum of nh.h over what stands before it.
 */
struct addr_domains {
	__u64 bits;
	__u32 carried;
	__u32 pad;
	__u64 csum;
};

/* ifindex: the interface a guest's packets come in on, 0 for this host */
struct flow_key {
	struct ip saddr;
	struct ip daddr;
	__be16 sport;
	__be16 dport;
	__u8 proto;
	__u8 pad[3];
	__u32 ifindex;
};

/* source: who sends it, the cookie of a socket of this host or a guest's MAC.
 * state: the only word that is changed in place. It says when the flow was last
 * seen, in seconds since boot, which ends have finished, and with the last bits
 * of id which write it is of, so that it is never changed in another flow.
 */
struct flow {
	__u64 source;
	struct endpoint to;
	__u32 gen;
	__u8 out;
	__u8 kind;
	__u8 pad[6];
	__u64 id;
	__u64 state;
};

#define FLOW_STATE(id, over, seen) \
	((__u64)(id) << 34 | (__u64)(over) << 32 | (__u32)(seen))
#define FLOW_TAG(state) ((state) >> 34)
#define FLOW_ID_TAG(id) ((__u64)(id) << 34 >> 34)
#define FLOW_DONE(state) ((__u32)((state) >> 32) & FLOW_OVER)
#define FLOW_SEEN(state) ((__u32)(state))

/* proto: as the IP header or the fragment header has it, before any other
 * extension header
 */
struct frag_key {
	struct ip saddr;
	struct ip daddr;
	__u32 id;
	__u32 ifindex;
	__u8 mac[6];
	__u8 proto;
	__u8 pad;
};

struct redirect_key {
	struct ip ip;
	__be16 port;
	__u16 proxy_port;
};

/* where a connection that was sent to a proxy was going */
struct redirect {
	struct endpoint to;
	__u32 gen;
	__u8 out;
	__u8 pad[7];
	__u64 id;
};

struct asker {
	struct ip ip;
	__be16 port;
	__u8 proto;
	__u8 pad;
};

/* who sent a hijacked query: its conditions, who it is in a domain_key, and
 * the interface it came in on, 0 for this host
 */
struct ask {
	__u64 bits;
	__u64 who;
	__u32 ifindex;
	__u32 pad;
	__u64 id;
};

/* the one that runs, and the one whose routing rule is still to be removed */
enum { ABOUT_NOW, ABOUT_BEFORE, ABOUT_MAX };

struct about {
	__u32 abi;
	__u32 mark_tproxy;
	__u32 rule_priority;
	__u32 rule_table;
	__u16 relay_port;
	__u8 accept_local;
	__u8 pad;
};

/* What `bpfroute stat` shows; doc/stat.md says what each means. The ones from
 * STAT_RELAY on are the daemon's.
 */
enum {
	STAT_INSERT_FAILED,
	STAT_ENTRY_REUSED,
	STAT_NO_STORAGE,
	STAT_NO_FLOW,
	STAT_RP_FILTER,
	STAT_MALFORMED,
	STAT_FRAG_NO_FIRST,
	STAT_NO_PROXY,
	STAT_NO_RULE,
	STAT_QUERY_DROPPED,
	STAT_BIND_LOST,
	STAT_EVENT_LOST,
	STAT_RELAY,
	STAT_ANSWER_LOST = STAT_RELAY,
	STAT_RELAY_UNKNOWN,
	STAT_RELAY_BUSY,
	STAT_RELAY_FAILED,
	STAT_RELAY_TIMEOUT,
	STAT_DOMAIN_CONFLICT,
	STAT_MAX
};

/* what the kernel answers `bpfroute route` with */
#define ROUTE_RECORDED 0x100

struct lpm4 {
	__u32 len;
	__u32 addr;
};

struct lpm6 {
	__u32 len;
	__u32 addr[4];
};

struct proc_name {
	char s[PROC_NAME];
};

struct unit_name {
	char s[UNIT_NAME];
};

/* the path of a socket, with zeros after it */
struct unix_path {
	char s[UNIX_PATH];
};

struct page {
	__u8 class[256];
};

struct config {
	__u64 netns;
	__u64 tcp_bits;
	__u64 udp_bits;
	__u64 saddr_mask;
	__u64 daddr_mask;
	__u32 id;
	__u32 mark_tproxy;
	__u32 mark_direct;
	__u32 mark_hijack;
	__u16 relay_port;
	__u16 nroutes;
	__u16 ndns;
	__u16 monitor;
};

enum {
	SEEN_HOST,
	SEEN_GUEST,
	SEEN_INBOUND,
	SEEN_CLOSED,
	SEEN_LISTEN,
	SEEN_ASK,
};

#define SEEN_FORCED 1
#define SEEN_PROXY 2

/* What the monitor is told: a flow and the rule that decided it, a flow or a
 * socket that is over, who listens on an address and port, who sent a query
 * that the relay answers. An address the kernel has not chosen yet is zero.
 */
#define SEEN_RING (1 << 18)
#define SEEN_WAKE_NS 20000000

struct seen {
	__u64 cookie;
	__u64 bits;
	__u64 cgroup;
	struct flow_key key;
	__u32 pid;
	__u32 uid;
	__u16 rule;
	__u8 what;
	__u8 out;
	struct mac mac;
	__u16 flags;
	__u16 pad[3];
	char proc[PROC_NAME];
};

#endif
