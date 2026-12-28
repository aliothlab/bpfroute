/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The layout of the tables that are pinned by name and outlive the daemon. A
 * change here needs another ABI: the next start then empties them.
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
/* the most that any table takes which the programs write */
#define NOTED_MAX 65536
/* the most addresses of this host that are known */
#define ADDRS_MAX 4096

enum { SOCK_UNSET, SOCK_NETNS_SELF, SOCK_NETNS_OTHER };
/* FLOW_ASKED: decided for what a socket sends to somewhere, before the kernel has
 * chosen the source; it is noted with none.
 */
enum { FLOW_DECIDED, FLOW_NAT, FLOW_INBOUND, FLOW_ASKED };
/* A TCP flow of a LAN host: who has finished sending, a reset is both; whether
 * the LAN host has sent more than its SYN; whether it counts as over until the
 * LAN host sends again. Any entry: it is being deleted.
 */
enum {
	FLOW_FIN_ORIG = 1,
	FLOW_FIN_REPLY = 2,
	FLOW_OVER = 3,
	FLOW_ANSWERED = 4,
	NOTED_GONE = 8,
	FLOW_SILENT = 16
};

/* seconds without a packet after which a UDP flow is decided afresh */
#define UDP_IDLE 120
/* after which a TCP connection need not be there any more, whatever its ends
 * know: RFC 5382 5, RFC 6146 3.5.2.2 if one of them has finished
 */
#define TCP_QUIET 7440
/* after which nobody waits for the rest of a packet: 30 for IPv4, 60 for IPv6 */
#define FRAG_IDLE 60

struct ip {
	__be32 a[4];
};

struct endpoint {
	struct ip ip;
	__be16 port;
	__u16 pad;
};

/* The program a socket is of: a file by its name, as proc() has it, and the
 * unit that runs it.
 */
struct program {
	__u64 cgroup;
	char proc[PROC_NAME];
};

/* Whose something is: of a program of this host, or of a device that came through
 * an inbound. Which of them, a field beside it says.
 */
#define DECLARE_PROGRAM_OR_DEVICE()     \
	union {                         \
		struct program program; \
		struct origin origin;   \
	}

/* A device by a number: its MAC, or else where it comes from, an IPv4 address or
 * the /64 of an IPv6 one, as that is what a network gives to one place. The first
 * 16 bits tell which: 0, 1, or those of an IPv6 address, which are neither for
 * any that is routed.
 */
#define DEVICE_V4 _BITULL(48)
#define DEVICE_IS_MAC(number) (!((number) >> 48))
#define DEVICE_IS_V4(number) ((number) >> 48 == 1)

/* A process by its number and when it began, in units of 2^20 ns: a number is
 * given again only after every other one has been.
 */
#define PROCESS_ID(pid, began) \
	((__u64)(pid) << 42 | ((began) >> 20 & ((1ull << 42) - 1)))
#define PROCESS_PID(id) ((__u32)((id) >> 42))
#define PROCESS_BEGAN(id) ((id) & ((1ull << 42) - 1))

/* What connect() decided, and for where: a connected socket stays with that. Of a
 * TCP socket only if it leaves by an interface of its own.
 */
struct held {
	struct endpoint to;
	__u32 gen;
	__u16 rule;
	__u8 out;
	__u8 there;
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
 * isn: with what sequence number the client of a connection to the relay began.
 * remote: it speaks from an address that is not this host's, as a proxy does.
 * device: the socket is a server's and carries the traffic of one, of origin and
 * not of the server's program; process is the number of that device.
 * marked: the mark that it got for its outbound; mark_was: what it had before.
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

/* What every value begins with that the programs write: see entry.h. state is the
 * only word that is changed in place: when the entry was last of use, in seconds
 * since boot, and above that FLOW_* and NOTED_GONE. source: who it is of, the
 * cookie of a socket of this host, a process or a device: a LAN host by its MAC.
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

/* not of eight bytes, for what is said at string_key(): those of one maker begin
 * alike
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

/* An address and who was answered with it: a process, a program whichever of its
 * processes it was, by its number in programs, or a LAN host by its MAC.
 */
enum { ASKED_BY_PROCESS, ASKED_BY_PROGRAM, ASKED_BY_LAN };

struct domain_key {
	struct ip ip;
	__u64 who;
	__u32 kind;
	__u32 pad;
};

/* The conditions of route on the domains that count for an address: the one it
 * was last answered for, and those of a rule with must. It counts while flushed
 * is what the table flushes says. last and must are the places of their records:
 * must one more than that of the first, 0 if there is none.
 */
struct known_domain {
	__u64 bits;
	__u32 flushed;
	__u32 last;
	__u32 must;
	__u32 pad;
};

/* A name that an address was answered for, whether it counts now or not: under
 * another configuration it may. order: the greater the later. next: the next
 * with must, as in known_domain. name and program are numbers of what stands in
 * strings; program is 0 for a LAN host.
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

/* A string, a name or a struct program, stands in as many parts as it needs.
 * No number is given twice. The kernel finds the bucket of a key of eight bytes
 * by nothing but its halves, one over the other: rhtab_hashfn_long() in
 * kernel/bpf/hashtab.c. So what differs from one key to the next is at the
 * bottom.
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
/* as if no two records had a name or a program in common */
#define STRINGS_MAX    \
	(DOMAINS_MAX * \
	 (STRING_PARTS(DNS_NAME) + STRING_PARTS(sizeof(struct program))))

/* ifindex: the interface a LAN host's packets come in on, 0 for this host */
struct flow_key {
	struct ip saddr;
	struct ip daddr;
	__be16 sport;
	__be16 dport;
	__u8 proto;
	__u8 pad[3];
	__u32 ifindex;
};

/* Only noted.state is ever changed. A flow whose outbound is to be another one
 * is another entry.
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

/* what the later fragments of a packet get */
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

/* where a connection that was sent to a proxy was going */
struct redirect {
	struct endpoint to;
	__u32 gen;
	__u8 out;
	__u8 pad[7];
};

/* A query as the relay hears of it. A port may be somebody else's by the time
 * something from it is read, so a datagram is known by a number that it was
 * given, which it carries as its priority, and a connection by its two ends
 * and the sequence number that it began with.
 */
struct dns_query_key {
	struct ip from;
	struct ip to;
	__be16 port;
	__u8 proto;
	__u8 pad;
	__u32 number;
};

/* Who sent a hijacked query: its conditions, the process as its source and the
 * program, or the MAC as its source and the interface it came in on. device: it is
 * that of origin, which came through an inbound.
 */
struct dns_query_src {
	struct noted noted;
	__u64 bits;
	DECLARE_PROGRAM_OR_DEVICE();
	__u32 ifindex;
	__u32 device;
};

#endif
