/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Configuration passed to the programs, and queries the daemon runs in them.
 * Created on every load by the same build, so changes here do not affect the
 * ABI.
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

/* link layer of an uplink: Ethernet or none */
enum { UPLINK_ETHER = 1, UPLINK_IP };
enum { DNS_PASS, DNS_HIJACK, DNS_REJECT };

/* in lpm4_pages: use the longer prefixes instead */
#define CLASS_SPLIT 255

/* A rule matches when all conditions in match are true. out is an outbound, or
 * DNS_PASS, DNS_HIJACK or DNS_REJECT for the rules of the dns section.
 */
struct rule {
	__u64 match;
	__u8 out;
	__u8 pad[7];
};

/* gen changes when the slot is reused for another outbound, which invalidates
 * entries with the previous gen. mark is only set for outbounds with their own
 * interface. announced: connections wait for the proxy, see struct syn.
 */
struct outbound {
	__u16 port;
	__u8 owned;
	__u8 announced;
	__u32 owner;
	__u32 gen;
	__u32 mark;
};

/* Current state of that interface. All zeros if it is missing or down; an
 * address is zero if the interface has none of that family.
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

/* socket path, padded with zeros */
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
	/* conditions that require the first datagram to be STUN, not just UDP
	 */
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

/* Input of `bpfroute route`: a connection from a source that no condition
 * matches, to an address associated with domains matching these conditions. If
 * any rule uses proto(stun), the result for a flow starting with STUN is
 * returned as well.
 */
struct route_query {
	__u64 bits;
	struct endpoint to;
	__u32 stun;
};

/* maps whose entries the daemon deletes when they expire or the map is full */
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

/* An entry to delete if its state has not changed. The batch size is limited
 * because softirqs are disabled meanwhile.
 */
#define EXPIRE_MAX 256

struct expire_query {
	__u32 table;
	__u32 pad;
	__u64 state;
	__u8 key[NOTED_KEY];
};

/* batch size, limited for the same reason */
#define SILENCE_MAX 256

struct neighbour {
	__u32 ifindex;
	struct ip ip;
};

/* An idle TCP flow of a LAN host. On return, the query is replaced by the
 * neighbour that packets to the LAN host are sent to, either the host itself or
 * a router. ifindex is 0 if it does not need to be probed.
 */
struct silence_query {
	union {
		struct flow_key key;
		struct neighbour via;
		__u64 pad[NOTED_KEY / 8];
	};
	__u64 state;
};

/* Maximum length of an IP packet with a SYN: all IPv4 and TCP options, or IPv6
 * with a short extension header
 */
#define SYN_MAX 128

/* First packet of a connection to a proxy that first has to connect to its
 * server, see src/handshake.h. The daemon sends the frame again when the proxy
 * is ready.
 *
 * port: port of the proxy. ifindex: the interface it arrived on, or lo.
 * bound: the interface the socket is bound to, or 0. l4: offset of the TCP
 * header in the packet.
 */
struct syn {
	struct endpoint from;
	struct endpoint to;
	__u32 ifindex;
	__u32 bound;
	__u32 mark;
	__u16 port;
	__u16 len;
	__u16 l4;
	__u8 eth[14];
	__u8 packet[SYN_MAX];
};

/* Reasons to wake the daemon: a proxy bound a UDP socket, or a map is full. */
#define WAKE_BIND 0x1
#define WAKE_FULL 0x2

#endif
