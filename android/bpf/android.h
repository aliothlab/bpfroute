/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Shared by the programs and the daemon on Android, in addition to
 * src/bpf/abi.h and config.h.
 */
#ifndef ANDROID_H
#define ANDROID_H

/* Bit of the mark for policy routing. netd uses the lower bits and leaves this
 * one unused, see Fwmark.h in system/netd.
 */
#define MARK 0x200000
/* Mark that netd sets on sockets: the network ID, explicitlySelected,
 * protectedFromVpn and the permission. A socket needs the permission to use
 * networks that are restricted to the system, and the rules of these networks
 * contain the same bits. 99 is the network ID of tethered devices, see
 * INetd.aidl.
 */
#define MARK_NETWORK 0xffff
#define MARK_CHOSEN 0x10000
#define MARK_PROTECTED 0x20000
#define MARK_SYSTEM 0xc0000
#define NET_LOCAL 99
/* priorities of the rules for explicitly selected networks and for the default
 * network, see RouteController.h
 */
#define PRIORITY_CHOSEN 16000
#define PRIORITY_DEFAULT 31000
/* before all rules of netd, which start at 10000, see RouteController.h */
#define PRIORITY 9000
/* netd uses the interface index plus 1000 as the routing table */
#define NETD_TABLES 1000
#define TABLE 990

/* UIDs per user and app, see UserHandle.java and Process.java. The SDK sandbox
 * of an app has the UID of the app plus SANDBOX.
 */
#define PER_USER 100000
#define FIRST_SANDBOX 20000
#define LAST_SANDBOX 29999
#define SANDBOX 10000

/* Client of a query or a connection, by UID. Never 0, which is reserved in the
 * source of an entry.
 */
#define WHO(uid) (1ull << 32 | (uid))
#define WHO_UID(who) ((__u32)(who))

/* netd records the UID that the traffic of a socket is accounted to. System
 * apps set it with TrafficStats.setThreadStatsUid() when they act for another
 * app. netd also does this for its own queries, with a system UID. See
 * UidTagValue and COOKIE_UID_MAP_SIZE in netd.h, and AID_MEDIA, which is used
 * for downloads, in android_filesystem_config.h.
 */
#define TAGS "/sys/fs/bpf/netd_shared/map_netd_cookie_tag_map"
#define TAGS_MAX 10000
#define FIRST_APP 10000
#define FIRST_SYSTEM 1000 /* AID_SYSTEM */
#define UID_RADIO 1001
/* system resolver, for its own connections: AID_DNS */
#define UID_DNS 1051
#define MEDIA 1013
struct tag {
	__u32 uid;
	__u32 tag;
};

/* Key for a network by its netd network ID. Interfaces use their index.
 * NET_OTHER is any network that is neither the default one nor restricted to
 * the system.
 */
#define NET_OF(netid) (1u << 31 | (netid))
enum { NET_OTHER = 1, NET_DEFAULT, NET_SYSTEM };
#define NETS_MAX 256

/* Unit of time in /proc, USER_HZ. Also used where seconds are too coarse. */
#define TICKS 100

/* Limit for the headers of a SYN without data: IPv6 with an extension header, and
 * TCP with all options
 */
#define SYN_MAX 128
/* First packet of a proxied connection, starting with the IP header. The checksum
 * only covers the pseudo header, as for any packet that has not reached a device
 * yet.
 */
struct syn {
	struct flow_key key;
	__u32 mark;
	__u16 len;
	__u16 tcp; /* offset of the TCP header */
	__u8 out;
	__u8 v6;
	__u8 packet[SYN_MAX];
};

/* DNS relay, in addition to the outbounds */
#define OUT_RELAY OUT_MAX
/* index in the socket map, for each outbound and the relay by protocol */
#define SOCKET_OF(out, udp) ((__u32)(out) * 2 + (udp))
#define SOCKETS SOCKET_OF(OUT_RELAY + 1, 0)

#define FLOWS_MAX 16384
#define QUERIES_MAX 1024
#define FRAGMENTS_MAX 1024
#define APPS_MAX 4096
#define RANGES_MAX 64

/* Decision for a TCP connection, stored with the socket and independent of
 * later configurations. INBOUND: initiated by the peer. TURNS: packets do not
 * leave this device.
 */
enum { CHOICE_INBOUND, CHOICE_LEAVES, CHOICE_TURNS };

/* config: ID of the configuration. forced: outbound plus one, for sockets of
 * the daemon with a fixed outbound. out: outbound of an outgoing connection.
 * is: CHOICE_IS_*.
 */
struct choice {
	__u32 config;
	__u8 way;
	__u8 forced;
	__u8 out;
	__u8 is;
};

/* system(essential) matches; already counted in struct trouble */
#define CHOICE_IS_ESSENTIAL 1
#define CHOICE_IS_COUNTED 2
/* Only for flows: a proxied QUIC connection, whether the app has sent again after
 * AGAIN_AFTER without having received a response, and whether the server had
 * responded to other connections by then.
 */
#define CHOICE_IS_QUIC 4
#define CHOICE_IS_AGAIN 8
#define CHOICE_IS_ALONE 16

/* In seconds. With RFC 9002, the first packet is sent again after one second,
 * then after two more. An app that has given up earlier did not need the
 * response, for example because TCP was faster.
 */
#define AGAIN_AFTER 2

/* Decision for a flow. It applies to datagrams of the same socket, and
 * sk_lookup uses it to find the socket of the proxy. For TCP it is a copy of
 * the decision in struct choice.
 */
struct flow_choice {
	__u64 cookie;
	__u32 config;
	__u32 uid;
	__u32 for_uid; /* 0 if unknown */
	__u32 began; /* seconds since boot, including suspend */
	__u32 seen;
	/* process that sent the first packet and its start time in ticks since
	 * boot, as in /proc, or 0 if unknown
	 */
	__u32 pid;
	__u32 pid_since;
	__u16 rule; /* RULE_MAX if no rule was evaluated */
	__u8 out;
	__u8 is; /* CHOICE_IS_* */
	__u32 heard; /* QUIC: time of the last response, 0 if none */
};

/* Rejected flows are aggregated, because apps retry them frequently and would
 * evict other entries. out: outbound of the flow, which is a proxy if the
 * client is not running.
 */
struct refusal_key {
	struct ip daddr;
	__u32 uid;
	__u32 for_uid;
	__be16 dport;
	__u8 proto;
	__u8 out;
};

/* began and seen are the times of the first and the last flow, the other
 * members describe the last one. See struct flow_choice.
 */
struct refusal {
	__u32 count;
	__u32 config;
	__u32 began;
	__u32 seen;
	__u32 pid;
	__u32 pid_since;
	__u32 rule;
};

#define REFUSALS_MAX 4096

/* A rule that can apply to a sender, regardless of the destination. The first one
 * decides whether all traffic of the sender is rejected. sender: its conditions
 * that only depend on the sender. rule: its index, or RULE_MAX if it allows some
 * traffic. Rules that only reject some traffic are left out.
 */
struct closing {
	__u64 sender;
	__u32 rule;
};

/* UIDs without network, both ends included. */
struct blocked_range {
	__u32 from, to;
};

/* A DNS lookup of an app without network, padded with null bytes. */
struct lookup {
	__u32 uid;
	char name[256];
};

#define LOOKUPS_MAX 1024

/* A query, identified by its addresses and, for UDP, its ID. mark: mark of the
 * socket, which identifies its network.
 */
struct query {
	struct dns_query_src src;
	__u32 mark;
	__u32 pad;
};

/* inclusive; ranges may overlap */
struct uid_range {
	__u32 from;
	__u32 to;
	__u64 bits;
};

/* State that is pinned and lost on reboot: the layout of the pinned maps and
 * changes to the system. accept_local: original value for lo. since: wall-clock
 * time when the user started the service. cleared: flows up to this time are
 * hidden, in seconds since boot.
 */
struct before {
	__u32 abi;
	__u32 accept_local;
	__u64 since;
	__u32 cleared;
	__u32 pad;
};

/* Text of a rule for display. file: file of its app set, for RULE_APP and
 * RULE_LAN.
 */
#define ROUTE_TEXT 120
#define SET_FILE 128
struct route_text {
	char s[ROUTE_TEXT];
	char file[SET_FILE];
	__u32 kind;
};

/* RULE_OWN: traffic of the client, precedes all other rules */
enum {
	RULE_CONF,
	RULE_APP,
	RULE_DNS,
	RULE_LAN,
	RULE_EXEMPT,
	RULE_FINAL,
	RULE_OWN,
};

/* current configuration; id: see struct config */
struct in_use {
	__u32 id;
	__u32 nroutes;
	__u32 held;
	__u32 nouts;
};

/* State of the servers, derived from existing connections: time of the last
 * response, failed connection and missing response, in ticks since boot, or 0
 * if none. nsilent: number of missing responses since the last response.
 */
struct server_health {
	__u32 answered;
	__u32 unreachable;
	__u32 silent;
	__u32 nsilent;
	__u32 tried; /* last failed test by the daemon, see doubt.c */
	__u32 answered_quic; /* last response to an app over QUIC */
};

/* timeout for a response after data was sent */
#define ANSWER_WITHIN (5 * TICKS)

/* Consecutive proxied TCP connections of an app without a response. QUIC is
 * handled through the flows, see android/troubles.c. They only count if the
 * server has responded to other connections in the meantime, which rules out a
 * problem with the server.
 * began, last: time of the request of the first and the last connection, in
 * ticks since boot.
 * open: whether the last one counts is not known yet.
 * several: they had different destination addresses.
 */
struct trouble {
	__u32 began;
	__u32 last;
	__u32 count;
	__u16 open;
	__u16 several;
	struct ip to; /* destination of the last one */
};

#define TROUBLES_MAX 1024
/* server: time of its last response. The ticks wrap around after 497 days. */
static inline bool answered_after(__u32 server, __u32 asked)
{
	return (__s32)(server - asked) > 0;
}

/* whether the last connection counts, if that was unknown */
static inline bool trouble_counts(const struct trouble *t, __u32 server)
{
	return t->open && answered_after(server, t->last);
}

/* number of connections until it is reported */
#define TROUBLES 3
/* timeout after which a connection counts as without a response */
#define TROUBLE_WITHIN (10 * TICKS)

/* Key for an app whose conditions have changed, for all users or for one. */
#define CHANGED_ALL(id) (id)
#define CHANGED_ONE(uid) (1u << 31 | (uid))

/* A process of the service was terminated by a signal. at: seconds since boot.
 * by_uid, by, parent: sender of the signal and its parent process.
 */
#define ENDINGS 8
struct ending {
	__u32 at;
	__u32 pid;
	__u32 sig;
	__u32 by_pid;
	__u32 by_uid;
	char name[16];
	char by[16];
	char parent[16];
};

/* monitored processes; the client is a child of the daemon */
enum { ENDING_SERVICE, ENDING_DAEMON, ENDING_OF };

#define ANDROID_ABI (ABI << 8 | 5)

#endif
