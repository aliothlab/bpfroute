/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Layout of the maps that are pinned by name and outlive the daemon. Any change
 * here requires a new ABI number, which makes the next start discard their
 * contents.
 */
#ifndef ABI_H
#define ABI_H

#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/const.h>
#include "origin.h"

#define ABI 25

#define LOOPBACK_IFINDEX 1

#define OUT_MAX 32
#define OUT_REJECT 0xfe
/* of a rule alone, on Android: what it lets through leaves as it is */
#define OUT_LAN_ONLY 0xfd
#define OUT_LOCAL 0xff

#define PROC_NAME 64
#define DNS_NAME 256
#define DOMAINS_MAX 32768
/* maximum entries of each map written by the programs */
#define NOTED_MAX 65536
/* maximum number of known local addresses */
#define ADDRS_MAX 4096

enum { SOCK_UNSET, SOCK_NETNS_SELF, SOCK_NETNS_OTHER };
/* FLOW_ASKED: decided at connect() or sendmsg(), before the kernel has chosen a
 * source address. Recorded without a source.
 */
enum { FLOW_DECIDED, FLOW_NAT, FLOW_INBOUND, FLOW_ASKED };
/* Flags of a flow or fragment entry. FLOW_FIN_*: the direction is closed; an
 * RST closes both. FLOW_ANSWERED: the LAN host has sent more than its SYN.
 * FLOW_SILENT: the connection is considered dead until the LAN host sends
 * again. NOTED_GONE: the entry is being deleted.
 */
enum {
	FLOW_FIN_ORIG = 1,
	FLOW_FIN_REPLY = 2,
	FLOW_OVER = 3,
	FLOW_ANSWERED = 4,
	NOTED_GONE = 8,
	FLOW_SILENT = 16
};

/* idle time in seconds after which a UDP flow is decided again */
#define UDP_IDLE 120
/* Idle time in seconds after which a TCP connection may no longer exist: RFC
 * 5382 section 5, and RFC 6146 section 3.5.2.2 for half-closed connections.
 */
#define TCP_QUIET 7440
/* reassembly timeout: 30 s for IPv4, 60 s for IPv6 */
#define FRAG_IDLE 60

struct ip {
	__be32 a[4];
};

struct endpoint {
	struct ip ip;
	__be16 port;
	__u16 pad;
};

/* Program that owns a socket: the name of its executable, as matched by proc(),
 * and the cgroup of its unit.
 */
struct program {
	__u64 cgroup;
	char proc[PROC_NAME];
};

/* Owner of a socket or query: either a local program or a device connected
 * through an inbound. A field next to it tells which.
 */
#define DECLARE_PROGRAM_OR_DEVICE()     \
	union {                         \
		struct program program; \
		struct origin origin;   \
	}

/* Device number: the MAC address or, without one, the remote address, either
 * IPv4 or the /64 prefix of an IPv6 address, since a /64 is usually assigned to
 * one site. The upper 16 bits distinguish them: 0 for a MAC, 1 for IPv4,
 * anything else for IPv6. No routable IPv6 address starts with 0 or 1.
 */
#define DEVICE_V4 _BITULL(48)
#define DEVICE_IS_MAC(number) (!((number) >> 48))
#define DEVICE_IS_V4(number) ((number) >> 48 == 1)

/* A process is identified by its PID and start time in units of 2^20 ns. A PID
 * is not reused within one unit of time.
 */
#define PROCESS_ID(pid, began) \
	((__u64)(pid) << 42 | ((began) >> 20 & ((1ull << 42) - 1)))
#define PROCESS_PID(id) ((__u32)((id) >> 42))
#define PROCESS_BEGAN(id) ((id) & ((1ull << 42) - 1))

/* Decision made by connect(), and the destination it applies to. A connected
 * socket keeps it. For TCP, only set when the outbound has its own interface.
 */
struct held {
	struct endpoint to;
	__u32 gen;
	__u16 rule;
	__u8 out;
	__u8 there;
};

/* State of a socket. connect() and sendmsg() write it under the socket lock,
 * but the egress program reads it without the lock. A packet must therefore not
 * depend on any field that a later call may change. This includes bits, the
 * conditions matched under configuration number config; egress evaluates them
 * again.
 *
 * peer: destination passed to connect(), when redirected or relayed is set.
 * asked: original destination of the last hijacked query.
 * relay: address the queries were redirected to.
 * isn: initial sequence number of a connection to the relay.
 * remote: bound to a non-local address, as a proxy's reply socket is.
 * device: owned by a Shadowsocks server and carrying the traffic of the device
 * in origin. process then holds the device number.
 * marked: mark set for the outbound.
 * mark_was: mark before that.
 */
struct sock_info {
	__u64 bits;
	DECLARE_PROGRAM_OR_DEVICE();
	__u64 process;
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
	__u8 remote;
	__u8 device;
	__u8 pad;
	__u32 isn;
	struct endpoint peer;
	struct endpoint asked;
	struct endpoint relay;
	struct held held;
	__u32 marked;
	__u32 mark_was;
	__u32 pad2;
};

/* Header of values written only by the daemon, see publish.h. */
struct published {
	struct bpf_spin_lock lock;
	__u32 pad;
};

#define PUBLISHED(type)                \
	struct {                       \
		struct published head; \
		type data;             \
	}

/* Header of values written by the programs, see entry.h. Only state is modified
 * in place: the time of last use in seconds since boot, and FLOW_* and
 * NOTED_GONE in the upper half. source identifies the sender: a socket cookie,
 * a process, or a device number.
 */
struct noted {
	__u64 state;
	__u64 source;
};

#define NOTED_STATE(bits, seen) ((__u64)(bits) << 32 | (__u32)(seen))
#define NOTED_BITS(state) ((__u32)((state) >> 32))
#define NOTED_SEEN(state) ((__u32)(state))

struct dev_addrs {
	struct ip v4;
	struct ip v6;
	struct ip link;
};

/* Padded to more than 8 bytes, because addresses of one vendor differ only in
 * the last bytes. See string_key().
 */
struct mac {
	__u8 a[6];
	__u16 pad[3];
};

struct udp_local_key {
	struct ip peer;
	__be16 peer_port;
	__be16 port;
};

struct udp_local_addr {
	struct noted noted;
	struct ip ip;
};

/* An address and who resolved it: a process, a program identified by its number
 * in the programs map, or a LAN host identified by its MAC address.
 */
enum { ASKED_BY_PROCESS, ASKED_BY_PROGRAM, ASKED_BY_LAN };

struct domain_key {
	struct ip ip;
	__u64 who;
	__u32 kind;
	__u32 pad;
};

/* Domain conditions that apply to an address: those of the most recently
 * resolved name, and those of rules with must. Valid while flushed equals the
 * current value in the flushes map. last and must are indices into records;
 * must is offset by one, 0 means none.
 */
struct known_domain {
	__u64 bits;
	__u32 flushed;
	__u32 last;
	__u32 must;
	__u32 pad;
};

/* One name that resolved to an address. Records are kept even if they do not
 * affect the current decision, since another configuration may use them. A
 * greater order is more recent. next is the next record with must, encoded like
 * known_domain.must. name and program are numbers in the strings map; program
 * is 0 for LAN hosts.
 */
struct record {
	__u64 order;
	struct ip ip;
	__u64 who;
	__u64 program;
	__u64 name;
	__u32 kind;
	__u32 flushed;
	__u32 next;
	__u32 pad;
};

/* A string (a name or a struct program) is split into parts, and numbers are
 * never reused. For 8-byte keys, rhtab_hashfn_long() in kernel/bpf/hashtab.c
 * only XORs the two halves, so the bits that vary most must be the lowest.
 */
#define STRING_PART 40

static inline __u64 string_key(__u64 number, __u32 part)
{
	return number >> 32 << 40 | (__u64)part << 32 | (__u32)number;
}

static inline __u64 string_number(__u64 key)
{
	return key >> 40 << 32 | (__u32)key;
}

struct string_part {
	char s[STRING_PART];
};

#define STRING_PARTS(size) (((size) + STRING_PART - 1) / STRING_PART)
/* worst case: no two records share a name or program */
#define STRINGS_MAX    \
	(DOMAINS_MAX * \
	 (STRING_PARTS(DNS_NAME) + STRING_PARTS(sizeof(struct program))))

/* ifindex: ingress interface for LAN hosts, 0 for this host */
struct flow_key {
	struct ip saddr;
	struct ip daddr;
	__be16 sport;
	__be16 dport;
	__u8 proto;
	__u8 pad[3];
	__u32 ifindex;
};

/* Only noted.state is modified in place. Changing the outbound requires a new
 * entry.
 */
struct flow {
	struct noted noted;
	struct endpoint to;
	__u32 gen;
	__u8 out;
	__u8 kind;
	__u16 rule;
	__u8 pad[4];
};

/* proto: next header after the fragment header, before any extension header */
struct frag_key {
	struct ip saddr;
	struct ip daddr;
	__u32 id;
	__u32 ifindex;
	__u8 mac[6];
	__u8 proto;
	__u8 pad;
};

/* result applied to the remaining fragments of a packet */
struct verdict {
	struct noted noted;
	__u32 mark;
	__u32 refused;
};

struct redirect_key {
	struct ip ip;
	__be16 port;
	__u16 proxy_port;
};

/* original destination of a connection redirected to a proxy */
struct redirect {
	struct endpoint to;
	__u32 gen;
	__u8 out;
	__u8 pad[7];
};

/* Identifies a query to the relay. The source port may have been reused by the
 * time the relay reads the query, so a datagram is identified by a unique
 * number carried in skb->priority, and a connection by its addresses and
 * initial sequence number.
 */
struct dns_query_key {
	struct ip from;
	struct ip to;
	__be16 port;
	__u8 proto;
	__u8 pad;
	__u32 number;
};

/* Sender of a hijacked query. For local programs, noted.source is the process;
 * for LAN hosts it is the MAC address and ifindex is the ingress interface.
 * device: the query came from the device in origin through an inbound.
 */
struct dns_query_src {
	struct noted noted;
	__u64 bits;
	DECLARE_PROGRAM_OR_DEVICE();
	__u32 ifindex;
	__u32 device;
};

#endif
