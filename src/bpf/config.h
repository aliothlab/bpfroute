/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the daemon tells the programs of the configuration in use, and what it
 * asks them. It is made anew whenever the programs are loaded, both sides of it
 * from the same build: a change here needs no other ABI.
 */
#ifndef CONFIG_H
#define CONFIG_H

#include "abi.h"

#define MATCH_MAX 64
#define RULE_MAX 256
#define UNIT_NAME 256
#define CGROUP_PATH 1024
#define CGROUPS_MAX 65536
#define UNIX_PATH 108
#define ADDRS_OF_EXIT 16

/* how a marked packet leaves an interface: behind an Ethernet header or not */
enum { UPLINK_ETHER = 1, UPLINK_IP };
enum { DNS_PASS, DNS_HIJACK, DNS_REJECT };

/* in lpm4_pages: look the address up among the longer prefixes */
#define CLASS_SPLIT 255

/* A rule holds when every condition in match is true; out is an outbound, or
 * for the rules of the dns section DNS_PASS, DNS_HIJACK or DNS_REJECT.
 */
struct rule {
	__u64 match;
	__u8 out;
	__u8 pad[7];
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

struct lpm4 {
	__u32 len;
	__be32 addr;
};

struct lpm6 {
	__u32 len;
	__be32 addr[4];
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
	/* that need the first datagram to be STUN: UDP alone does not do */
	__u64 stun_bits;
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

/* What `bpfroute route` asks the kernel: the outbound of a connection to there
 * from somebody that no condition names and to whom the address stands for a
 * domain with these conditions. stun: of a flow that begins with STUN instead,
 * if any rule tells them apart.
 */
struct route_query {
	__u64 bits;
	struct endpoint to;
	__u32 stun;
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

/* as many flows as are examined at once, for the same reason */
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
#define WAKE_BIND 0x1
#define WAKE_FULL 0x2

#endif
