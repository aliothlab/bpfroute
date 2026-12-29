/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the programs and the daemon of Android share, besides src/bpf/abi.h and
 * config.h.
 */
#ifndef ANDROID_H
#define ANDROID_H

/* The bit of the mark that takes a packet to the table of this program. netd
 * uses the ones below, and says that this one is free: Fwmark.h in system/netd.
 */
#define MARK 0x200000
/* What netd puts into the mark of a socket: the number of its network, that it
 * was chosen by who made the socket and is not the default one, that it goes
 * past a VPN even if nothing else may, and that who did so may use the networks
 * that only the system may. A rule for such a network asks for the same bits.
 * The number of the network of those who are connected to this phone is 99:
 * INetd.aidl.
 */
#define MARK_NETWORK 0xffff
#define MARK_CHOSEN 0x10000
#define MARK_PROTECTED 0x20000
#define MARK_SYSTEM 0xc0000
#define NET_LOCAL 99
/* RouteController.h: the rules of a network that was chosen, and of the default
 * one
 */
#define PRIORITY_CHOSEN 16000
#define PRIORITY_DEFAULT 31000
/* before every rule of netd's, the first of which is at 10000:
 * RouteController.h
 */
#define PRIORITY 9000
/* netd gives an interface the table of its number and 1000 */
#define NETD_TABLES 1000
#define TABLE 990

/* UserHandle.java and Process.java: each user has this many numbers, of which
 * each app has one. A part of the app that is shut in for advertising has the
 * number of the app and SANDBOX.
 */
#define PER_USER 100000
#define FIRST_SANDBOX 20000
#define LAST_SANDBOX 29999
#define SANDBOX 10000

/* Who asks for a name and who connects: the user, never 0 as the source of an
 * entry may not be.
 */
#define WHO(uid) (1ull << 32 | (uid))
#define WHO_UID(who) ((__u32)(who))

/* netd notes for a socket whose traffic it is, which an app of the system says
 * if it acts for another one: setThreadStatsUid() of TrafficStats. It says so
 * of its own queries as well, with a number of the system's. UidTagValue,
 * COOKIE_UID_MAP_SIZE and AID_MEDIA, whose downloads are such: netd.h,
 * android_filesystem_config.h.
 */
#define TAGS "/sys/fs/bpf/netd_shared/map_netd_cookie_tag_map"
#define TAGS_MAX 10000
#define FIRST_APP 10000
#define UID_RADIO 1001
/* the resolver of the system, when it asks for itself: AID_DNS */
#define UID_DNS 1051
#define MEDIA 1013
struct tag {
	__u32 uid;
	__u32 tag;
};

/* The networks by their number at netd's, and their interfaces by theirs.
 * NET_OTHER: neither is it the default one, nor is it for the system alone.
 */
#define NET_OF(netid) (1u << 31 | (netid))
enum { NET_OTHER = 1, NET_DEFAULT, NET_SYSTEM };
#define NETS_MAX 256

/* So many a second in /proc: USER_HZ. What is to be told apart within a second
 * has it as well.
 */
#define TICKS 100

/* besides the outbounds: the relay for DNS */
#define OUT_RELAY OUT_MAX
/* in the table of the sockets: of each outbound and of the relay, by protocol
 */
#define SOCKET_OF(out, udp) ((__u32)(out) * 2 + (udp))
#define SOCKETS SOCKET_OF(OUT_RELAY + 1, 0)

#define FLOWS_MAX 16384
#define QUERIES_MAX 1024
#define FRAGMENTS_MAX 1024
#define APPS_MAX 4096
#define RANGES_MAX 64

/* What was decided for a TCP connection stays with its socket, whatever became
 * of the configuration that it was decided by. INBOUND: somebody else began it.
 * TURNS: no packet of it leaves this device.
 */
enum { CHOICE_INBOUND, CHOICE_LEAVES, CHOICE_TURNS };

/* config: which configuration it is of. forced: a socket of the daemon, one
 * more than the outbound that whatever it sends leaves by. out: of a connection
 * that this device began. is: CHOICE_IS_*.
 */
struct choice {
	__u32 config;
	__u8 way;
	__u8 forced;
	__u8 out;
	__u8 is;
};

/* the condition system(essential) holds for it; it is one of those in a row
 * that had no answer while the server had one for others
 */
#define CHOICE_IS_ESSENTIAL 1
#define CHOICE_IS_COUNTED 2
/* Of a flow alone: it is a connection of QUIC by a proxy, and had no answer when
 * its app sent something again after AGAIN_AFTER.
 */
#define CHOICE_IS_QUIC 4
#define CHOICE_IS_AGAIN 8

/* Seconds. RFC 9002: the first packet is sent again after one, then after two
 * more. An app that has given up before did not want an answer, as when TCP was
 * faster.
 */
#define AGAIN_AFTER 2

/* What was decided for two ends. A datagram is judged by it as long as it is of
 * the same socket, and the proxy's socket is found by it. For TCP it says what
 * the choice says.
 */
struct flow_choice {
	__u64 cookie;
	__u32 config;
	__u32 uid;
	__u32 for_uid; /* 0: it does not say for whom */
	__u32 began; /* seconds since the phone started, those asleep as well */
	__u32 seen;
	/* the process that has sent the first packet, and when that one was
	 * started, in ticks since the phone was, as /proc says it; 0 if that is
	 * not known
	 */
	__u32 pid;
	__u32 pid_since;
	__u16 rule; /* RULE_MAX: none was asked */
	__u8 out;
	__u8 is; /* CHOICE_IS_* */
	__u32 heard; /* of QUIC: when something came last, 0 if nothing did */
};

/* What was refused is not noted each by itself: an app that is refused tries
 * again and again, and would leave no room for anything else. out: as for a
 * flow; what is for a proxy is refused while there is no client.
 */
struct refusal_key {
	struct ip daddr;
	__u32 uid;
	__u32 for_uid;
	__be16 dport;
	__u8 proto;
	__u8 out;
};

/* began, seen: the first time and the last one. The rest is that of the last
 * one, see struct flow_choice.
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

/* A query as it was sent: the two ends, and the ID that it has over UDP. mark:
 * the one of the socket, which says to Android which network it is for.
 */
struct query {
	struct dns_query_src src;
	__u32 mark;
	__u32 pad;
};

/* the numbers from this one to that, which other ranges may have as well */
struct uid_range {
	__u32 from;
	__u32 to;
	__u64 bits;
};

/* What was changed in the system and is not seen there, and the layout of the
 * tables that are pinned. It goes with the machine, as they do. accept_local:
 * that of lo, as it was. since: the time of the clock when the user started
 * this. cleared: flows that began until then are not to be shown, by the time
 * since the phone started.
 */
struct before {
	__u32 abi;
	__u32 accept_local;
	__u64 since;
	__u32 cleared;
	__u32 pad;
};

/* A rule as it stands in the configuration, for who asks. file: that of the set
 * of apps, if the rule asks for one and for nothing else.
 */
#define ROUTE_TEXT 120
#define SET_FILE 128
struct route_text {
	char s[ROUTE_TEXT];
	char file[SET_FILE];
	__u32 kind;
};

/* RULE_OWN: of the client, before all others */
enum {
	RULE_CONF,
	RULE_APP,
	RULE_DNS,
	RULE_LAN,
	RULE_EXEMPT,
	RULE_FINAL,
	RULE_OWN,
};

/* the configuration in use. id: that of struct config */
struct in_use {
	__u32 id;
	__u32 nroutes;
	__u32 held;
	__u32 nouts;
};

/* How the servers have answered of late, by the connections that were there
 * anyway: when the last one had an answer, could not be made, and had none. In
 * ticks since the phone started, 0 for never. silent: how many of the last kind
 * there were since one of the first.
 */
struct server_health {
	__u32 answered;
	__u32 unreachable;
	__u32 silent;
	__u32 nsilent;
	__u32 tried; /* when the daemon had no answer itself: doubt.c */
	__u32 answered_quic; /* an app, over QUIC */
};

/* how long after something was sent there has to be an answer */
#define ANSWER_WITHIN (5 * TICKS)

/* The connections of an app over TCP by a proxy that had no answer, one after
 * the other. Those over QUIC are among the flows: see android/troubles.c.
 * It counts only if the server has answered others meanwhile or after it: then
 * the server is not what is wrong. began, last: when the first one that counts
 * and the last one of all asked, in ticks since the phone started.
 * open: of the last one it is not known yet. several: they went to more than
 * one address.
 */
struct trouble {
	__u32 began;
	__u32 last;
	__u32 count;
	__u16 open;
	__u16 several;
	struct ip to; /* of the last one */
};

#define TROUBLES_MAX 1024
/* whether the last one does, if that was not known */
static inline bool trouble_counts(const struct trouble *t,
				  const struct server_health *h)
{
	return t->open && h->answered > t->last;
}

/* how many it takes until it is said */
#define TROUBLES 3
/* nothing in so many seconds is no answer */
#define TROUBLE_WITHIN (10 * TICKS)

/* An app whose conditions have changed, by its number in one table or the
 * other.
 */
#define CHANGED_ALL(id) (id)
#define CHANGED_ONE(uid) (1u << 31 | (uid))

/* A process of this program was ended by a signal. at: seconds since the phone
 * started. by_uid, by and parent: who sent it, its parent.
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

/* the processes that it is noted of; the client is a child of the daemon */
enum { ENDING_SERVICE, ENDING_DAEMON, ENDING_OF };

#define ANDROID_ABI (ABI << 8 | 5)

#endif
