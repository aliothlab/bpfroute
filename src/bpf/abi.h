/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the programs and user space both know: the layout of the tables. A
 * change to what is pinned by name needs another ABI.
 */
#ifndef ABI_H
#define ABI_H

#include <linux/types.h>
#include <linux/bpf.h>
#include "origin.h"

#define ABI 23

#define LOOPBACK_IFINDEX 1

#define OUT_MAX 32
#define ADDRS_OF_EXIT 16
#define OUT_REJECT 0xfe
#define OUT_LOCAL 0xff

#define MATCH_MAX 64
#define RULE_MAX 256
#define PROC_NAME 64
#define DNS_NAME 256
#define DOMAINS_MAX 32768
/* the most that any table takes which the programs write */
#define NOTED_MAX 65536
#define UNIT_NAME 256
#define CGROUP_PATH 1024
#define CGROUPS_MAX 65536
#define UNIX_PATH 108
/* the most addresses of this host that are known */
#define ADDRS_MAX 4096

/* how a marked packet leaves an interface: behind an Ethernet header or not */
enum { UPLINK_ETHER = 1, UPLINK_IP };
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
enum { DNS_PASS, DNS_HIJACK, DNS_REJECT };

/* seconds without a packet after which a UDP flow is decided afresh */
#define UDP_IDLE 120
/* after which a TCP connection need not be there any more, whatever its ends
 * know: RFC 5382 5, RFC 6146 3.5.2.2 if one of them has finished
 */
#define TCP_QUIET 7440
/* after which nobody waits for the rest of a packet: 30 for IPv4, 60 for IPv6 */
#define FRAG_IDLE 60

/* in lpm4_pages: look the address up among the longer prefixes */
#define CLASS_SPLIT 255

struct ip {
	__u32 a[4];
};

struct endpoint {
	struct ip ip;
	__be16 port;
	__u16 pad;
};

/* A rule holds when every condition in match is true; out is an outbound, or
 * for the rules of the dns section DNS_PASS, DNS_HIJACK or DNS_REJECT.
 */
struct rule {
	__u64 match;
	__u8 out;
	__u8 pad[7];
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
#define PROGRAM_OR_DEVICE               \
	union {                         \
		struct program program; \
		struct origin origin;   \
	}

/* A device by a number: its MAC, or else where it comes from, an IPv4 address or
 * the /64 of an IPv6 one, as that is what a network gives to one place. The first
 * 16 bits tell which: 0, 1, or those of an IPv6 address, which are neither for
 * any that is routed.
 */
#define DEVICE_V4 (1ull << 48)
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
	PROGRAM_OR_DEVICE;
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

/* gen changes when the place in the list is given to another outbound: what
 * was noted with another gen means the one before. mark: of one that leaves by an
 * interface of its own, or 0.
 */
struct outbound {
	__u16 port;
	__u8 owned;
	__u8 pad;
	__u32 owner;
	__u32 gen;
	__u32 mark;
};

/* That interface as it is now, all zeros if it is not there or down. An address
 * is zero if it has none.
 */
struct exit {
	__u32 ifindex;
	struct ip v4;
	struct ip v6;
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

/* not of eight bytes, for what is said at STRING_KEY(): those of one maker begin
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
#define STRING_KEY(number, part) \
	((__u64)(number) >> 32 << 40 | (__u64)(part) << 32 | (__u32)(number))
#define STRING_NUMBER(key) ((__u64)(key) >> 40 << 32 | (__u32)(key))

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
	PROGRAM_OR_DEVICE;
	__u32 ifindex;
	__u32 device;
};

/* What `bpfroute stat` shows; doc/stat.md says what each means. The ones from
 * STAT_RELAY on are the daemon's.
 */
enum {
	STAT_INSERT_FAILED,
	STAT_NO_STORAGE,
	STAT_NO_FLOW,
	STAT_RP_FILTER,
	STAT_MALFORMED,
	STAT_FRAG_NO_FIRST,
	STAT_NO_PROXY,
	STAT_NO_RULE,
	STAT_OIF_DOWN,
	STAT_OIF_WRONG,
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

/* What `bpfroute route` asks the kernel: the outbound of a connection to there
 * from somebody that no condition names and to whom the address stands for a
 * domain with these conditions.
 */
struct route_query {
	__u64 bits;
	struct endpoint to;
	__u32 pad;
};

/* The tables whose entries the daemon takes out, once they have been idle for
 * long enough or to make room.
 */
enum {
	NOTED_HOST_FLOWS,
	NOTED_LAN_FLOWS,
	NOTED_DNS_NAT,
	NOTED_UDP_LOCAL,
	NOTED_FRAGS,
	NOTED_QUERIES,
	NOTED_TABLES
};

#define NOTED_KEY 48

/* One entry that is to go, if it still has this state. As many as this are asked
 * for at once: softirqs wait for all of them.
 */
#define EXPIRE_MAX 256

struct expire_query {
	__u32 table;
	__u32 pad;
	__u64 state;
	__u8 key[NOTED_KEY];
};

/* as many flows as are looked at at once, for the same reason */
#define SILENCE_MAX 256

struct neighbour {
	__u32 ifindex;
	struct ip ip;
};

/* A TCP flow of a LAN host that was silent for a while. The answer is in its
 * place: the neighbour that packets for the LAN host go to, the LAN host itself
 * or a router, if it is worth asking whether it is there; ifindex is 0 if not.
 */
struct silence_query {
	union {
		struct flow_key key;
		struct neighbour via;
		__u64 pad[NOTED_KEY / 8];
	};
	__u64 state;
};

/* What the daemon is woken for: a proxy's new UDP socket, a table that is full. */
enum { WAKE_BIND, WAKE_FULL };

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

struct inbound_name {
	char s[INBOUND_NAME];
};

struct unit_name {
	char s[UNIT_NAME];
};

/* the path of a socket, with zeros after it */
struct unix_path {
	char s[UNIX_PATH];
};

struct lpm4_page {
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
	__u32 server_uid;
	__u32 client_uid;
	__u16 relay_port;
	__u16 nroutes;
	__u16 ndns;
	__u16 monitor;
	__u32 exits;
	__u32 pad;
};

enum {
	EVENT_HOST,
	EVENT_LAN,
	EVENT_INBOUND,
	EVENT_CLOSED,
	EVENT_LISTEN,
};

#define EVENT_FORCED 1
#define EVENT_PROXY 2
#define EVENT_DEVICE 4
#define EVENT_FROM_LAN 8

/* What the monitor is told: a flow and the rule that decided it, a flow or a
 * socket that is over, who listens on an address and port. An address the kernel
 * has not chosen yet is zero. ifindex: the interface that what came in for this
 * host did so on, one of lan if EVENT_FROM_LAN; 0 if there is none to tell of.
 */
#define EVENT_RING (1 << 18)
#define EVENT_WAKE_NS 20000000

struct flow_event {
	__u64 cookie;
	__u64 bits;
	__u64 process;
	PROGRAM_OR_DEVICE;
	struct flow_key key;
	__u32 pid;
	__u32 uid;
	__u16 rule;
	__u8 what;
	__u8 out;
	struct mac mac;
	__u16 flags;
	__u16 pad;
	__u32 ifindex;
};

#endif
