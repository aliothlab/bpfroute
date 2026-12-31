// SPDX-License-Identifier: GPL-2.0-or-later
/* Routing of the traffic of an Android phone. The programs are attached with
 * tcx to the egress of the uplinks, because netd uses the cgroup hooks for
 * connections and datagrams, and only allows one program for each.
 * DNS queries are sent by netd on behalf of the apps, so the app is identified
 * by the UID of the packet's socket.
 *
 * Traffic for a proxy or for the DNS relay is marked and redirected to the
 * ingress of lo. A policy routing rule for the mark delivers it locally, and
 * sk_lookup finds the socket through the recorded flow. If the rule, the socket
 * or the daemon is missing, the packet is dropped. The SYN of a proxied
 * connection takes a detour through the daemon, see announce().
 */
#include "older.h"
#include <linux/inet_diag.h>
#include <bpf/bpf_core_read.h>
#include "android.h"
#include "../../src/bpf/flow.h"
#include "../../src/bpf/takeover.h"
#include "../../src/bpf/reject.h"

#define UDP_HLEN 8

#define TCP_SYN_SENT 2
#define TCP_TIME_WAIT 6
#define TCP_CLOSE 7
#define TCP_NEW_SYN_RECV 12

/* tc_index of processed packets. With 464XLAT, a packet passes two interfaces:
 * the first one translates it from IPv4 to IPv6.
 */
#define JUDGED 0xb2f1

struct uid_range ranges[RANGES_MAX];
__u32 nranges;

struct closing closings[RULE_MAX];
__u32 nclosings;
/* outbound of the traffic that lan-only allows */
__u8 to_lan;
/* The client is not running. Traffic for proxies is rejected. */
__u8 held;
/* ports of the servers, in network byte order */
__be16 server_ports_of[OUT_MAX];

/* bit of system(essential), 0 if no rule uses it */
__u64 essential;

/* All existing connections have been processed: a connection without state was
 * initiated by the peer.
 */
__u32 settled;
/* listening ports, valid while processing existing connections */
__u64 listening[1024];
/* number of listening sockets of the client found by the last run */
__u32 registered;

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, int);
	__type(value, struct choice);
} choices SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, FLOWS_MAX);
	__type(key, struct flow_key);
	__type(value, struct flow_choice);
} flows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, REFUSALS_MAX);
	__type(key, struct refusal_key);
	__type(value, struct refusal);
} refusals SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, LOOKUPS_MAX);
	__type(key, struct lookup);
	__type(value, struct refusal);
} lookups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 16);
} syns SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, FRAGMENTS_MAX);
	__type(key, struct frag_key);
	__type(value, __u8);
} fragments SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, QUERIES_MAX);
	__type(key, struct dns_query_key);
	__type(value, struct query);
} queries SEC(".maps");

/* Conditions of apps for all users, by app ID. Those of a single user are in
 * by_uid.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, APPS_MAX);
	__type(key, __u32);
	__type(value, __u64);
} apps SEC(".maps");

/* apps to be processed by settle_apps(), see CHANGED_ALL() */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 2 * APPS_MAX);
	__type(key, __u32);
	__type(value, __u8);
} changed SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u32);
	__type(value, struct before);
} before SEC(".maps");

/* Type of each network and interface, NET_*, according to the rules of netd. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, NETS_MAX);
	__type(key, __u32);
	__type(value, __u32);
} nets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct server_health);
} health SEC(".maps");

/* By UID of the app. Connections made by a system app for another app belong to
 * the latter.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, TROUBLES_MAX);
	__type(key, __u32);
	__type(value, struct trouble);
} troubles SEC(".maps");

/* Time of the last response over TCP or QUIC, by the same UID, in ticks since
 * boot.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, TROUBLES_MAX);
	__type(key, __u32);
	__type(value, __u32);
} heard SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, TAGS_MAX);
	__type(key, __u64);
	__type(value, struct tag);
} tags SEC(".maps");

/* ---- senders and destinations ---- */

static __always_inline __u32 app_of(__u32 uid)
{
	__u32 id = uid % PER_USER;

	return id >= FIRST_SANDBOX && id <= LAST_SANDBOX ? uid - SANDBOX : uid;
}

/* Global functions, including the following ones, are verified once instead of
 * for each call.
 */
__weak __noinline __u64 uid_bits(__u32 uid)
{
	__u32 id = uid % PER_USER, i;
	__u64 bits = 0, *more;

	for (i = 0; i < RANGES_MAX; i++) {
		if (i >= nranges)
			break;
		if (ranges[i].from <= uid && uid <= ranges[i].to)
			bits |= ranges[i].bits;
	}
	more = bpf_map_lookup_elem(&apps, &id);
	if (more)
		bits |= *more;
	more = bpf_map_lookup_elem(&by_uid, &uid);
	if (more)
		bits |= *more;
	return bits;
}

/* UID of the app a system app uses this socket for, 0 if unknown. */
__weak __noinline __u32 for_whom(__u64 cookie, __u32 uid)
{
	struct tag *t = bpf_map_lookup_elem(&tags, &cookie);
	__u32 whom;

	if (!t || (uid % PER_USER < FIRST_APP && uid % PER_USER != MEDIA))
		return 0;
	whom = app_of(t->uid);
	return whom % PER_USER < FIRST_APP || whom == uid ? 0 : whom;
}

/* Rule with reject or lan-only that applies to all traffic of this sender,
 * including traffic that is not routed otherwise, or RULE_MAX. more: see judge().
 */
__weak __noinline __u32 closes(__u32 uid, __u64 more)
{
	__u64 bits;
	__u32 i;

	if (!nclosings)
		return RULE_MAX;
	bits = uid_bits(uid) | more;
	for (i = 0; i < RULE_MAX; i++) {
		if (i >= nclosings)
			break;
		if ((bits & closings[i].sender) == closings[i].sender)
			return closings[i].rule;
	}
	return RULE_MAX;
}

/* As closes(), for the sender and the app it acts for. Returns the stricter
 * one.
 */
__weak __noinline __u32 closes_either(__u32 uid, __u32 for_uid, __u64 more)
{
	__u32 rule = closes(uid, more), other;

	if (!for_uid || (rule < RULE_MAX && out_of(rule) == OUT_REJECT))
		return rule;
	other = closes(for_uid, more);
	return other < RULE_MAX ? other : rule;
}

/* Broadcast, multicast and link-local addresses. */
static __always_inline bool on_link(const struct ip *ip)
{
	__u32 top;

	if (!is_v4(ip))
		return bpf_ntohl(ip->a[0]) >> 24 == 0xff || link_local(ip);
	top = bpf_ntohl(ip->a[3]);
	return top >> 28 == 14 || top == 0xffffffff;
}

/* Address of this phone. */
static __always_inline bool own(const struct ip *ip)
{
	return !on_link(ip) && addr_is_local(ip);
}

/* RFC 1918 and RFC 4193 */
static __always_inline bool in_lan(const struct ip *ip)
{
	__u32 top;

	if (!is_v4(ip))
		return bpf_ntohl(ip->a[0]) >> 25 == 0xfc >> 1;
	top = bpf_ntohl(ip->a[3]);
	return top >> 24 == 10 || top >> 20 == 0xac1 || top >> 16 == 0xc0a8;
}

/* Outbound for a flow that matches such a rule. DNS is rejected even within the
 * LAN, because the resolver forwards queries to the internet.
 */
static __noinline __u8 closed(__u32 rule, const struct flow_key *key)
{
	bool asks = key->dport == bpf_htons(53) || key->dport == bpf_htons(853);

	return out_of(rule) == OUT_LAN_ONLY && !asks &&
			       (in_lan(&key->daddr) ||
				addr_is_local(&key->daddr)) ?
		       to_lan :
		       OUT_REJECT;
}

static __always_inline bool by_client(__u32 uid)
{
	return cfg.client_uid && uid == cfg.client_uid;
}

/* whether the traffic is delivered locally */
static __always_inline bool stays(__u8 out)
{
	return out == OUT_RELAY || proxy(out);
}

static __always_inline __u8 way_of(__u8 out)
{
	return out == OUT_REJECT || stays(out) ? CHOICE_TURNS : CHOICE_LEAVES;
}

/* Find the rule of a flow. Returns RULE_MAX if it is a query to be hijacked.
 * more: additional conditions that match, besides those of the addresses and
 * the sender. Proxies cannot reach link-local destinations.
 */
static __noinline __u32 judge(const struct flow_key *key, __u32 uid,
			      __u32 for_uid, __u64 more, __u8 *out)
{
	static const struct program none;
	__u32 rule = closes_either(uid, for_uid, more);
	__u64 matched;

	if (rule < RULE_MAX) {
		*out = closed(rule, key);
		return rule;
	}
	matched =
		uid_bits(uid) | more |
		dst_bits(&key->daddr, key->dport, key->proto, WHO(uid), &none);
	if (hijacks(matched)) {
		*out = OUT_RELAY;
		return RULE_MAX;
	}
	rule = rule_of(matched);
	*out = out_of(rule) == OUT_LAN_ONLY ? closed(rule, key) : out_of(rule);
	if (proxy(*out) && on_link(&key->daddr))
		*out = OUT_REJECT;
	return rule;
}

static __always_inline __u32 since_start(void)
{
	return bpf_ktime_get_boot_ns() / 1000000000;
}

/* ticks since boot, as used in struct server_health and struct trouble */
static __always_inline __u32 ticks_now(void)
{
	return bpf_ktime_get_boot_ns() / (1000000000 / TICKS);
}

/* The first packet of a flow is usually sent in the context of the app. If it
 * had to wait for address resolution, the current task is another one, usually
 * with a different UID.
 */
static __always_inline void note_process(struct flow_choice *f)
{
	struct task_struct *task = bpf_get_current_task_btf();

	if (app_of(BPF_CORE_READ(task, cred, fsuid.val)) != f->uid)
		return;
	f->pid = BPF_CORE_READ(task, tgid);
	f->pid_since = BPF_CORE_READ(task, group_leader, start_boottime) /
		       (1000000000 / TICKS);
}

static __always_inline bool refused(__u8 out)
{
	return out == OUT_REJECT || (held && proxy(out));
}

/* For display only. to: key in the map of refusals or lookups */
static __always_inline void add_refusal(void *map, const void *to,
					const struct flow_choice *f)
{
	struct refusal new = { .count = 1,
			       .config = cfg.id,
			       .began = f->began,
			       .seen = f->began,
			       .pid = f->pid,
			       .pid_since = f->pid_since,
			       .rule = f->rule },
		       *was = bpf_map_lookup_elem(map, to);

	if (!was) {
		if (bpf_map_update_elem(map, to, &new, BPF_ANY))
			count(STAT_INSERT_FAILED);
		return;
	}
	__sync_fetch_and_add(&was->count, 1);
	was->config = new.config;
	was->seen = new.seen;
	was->pid = new.pid;
	was->pid_since = new.pid_since;
	was->rule = new.rule;
}

static __noinline void note_refusal(const struct flow_key *key,
				    const struct flow_choice *f)
{
	struct refusal_key to = { .daddr = key->daddr,
				  .uid = f->uid,
				  .for_uid = f->for_uid,
				  .dport = key->dport,
				  .proto = key->proto,
				  .out = f->out };

	add_refusal(&refusals, &to, f);
}

/* The time and the process of f are set here. */
static __always_inline bool note(const struct flow_key *key,
				 struct flow_choice *f)
{
	note_process(f);
	f->config = cfg.id;
	f->began = since_start();
	f->seen = f->began;
	if (refused(f->out)) {
		note_refusal(key, f);
		return true;
	}
	if (!bpf_map_update_elem(&flows, key, f, BPF_ANY))
		return true;
	count(STAT_INSERT_FAILED);
	return false;
}

/* ---- traffic that cannot use a proxy ---- */

/* Whether the socket uses a network with a special purpose, such as calls or
 * MMS, whose servers are only reachable through that network. This also applies
 * to responses to tethered devices. Returns -1 if netd has just created the
 * network and its type is not known yet.
 */
static __always_inline int for_other_network(__u32 uid, __u32 mark,
					     __u32 ifindex)
{
	__u32 key = mark & MARK_CHOSEN ? NET_OF(mark & MARK_NETWORK) : ifindex;
	__u32 *net = bpf_map_lookup_elem(&nets, &key);

	if (!net && mark & MARK_CHOSEN)
		return -1;
	if (net && *net == NET_SYSTEM)
		return 1;
	if (!net || !(mark & MARK_CHOSEN) || *net != NET_OTHER)
		return 0;
	return uid % PER_USER == UID_RADIO ||
	       (mark & MARK_PROTECTED && (mark & MARK_NETWORK) == NET_LOCAL);
}

static __noinline int is_essential(struct __sk_buff *skb, __u32 uid)
{
	struct bpf_sock *sk = skb->sk;

	if (sk)
		sk = bpf_sk_fullsock(sk);
	return essential && sk ?
		       for_other_network(uid, sk->mark, skb->ifindex) :
		       0;
}

/* ---- redirecting and rejecting packets ---- */

/* Add an Ethernet header for ingress. Returns the interface to redirect to, or
 * 0 on failure: lo, or the egress interface for link-local destinations, which
 * are only valid on that link.
 */
static __noinline __u32 frame(struct __sk_buff *skb, struct pkt *p)
{
	struct ethhdr eth = {};
	__u32 to = LOOPBACK_IFINDEX;

	if (p->l3 && link_local(&p->key.daddr)) {
		if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)))
			return 0;
		__builtin_memcpy(eth.h_dest, eth.h_source, ETH_ALEN);
		to = skb->ifindex;
	} else if (!p->l3) {
		if (bpf_skb_change_head(skb, ETH_HLEN, 0))
			return 0;
		p->l3 += ETH_HLEN;
		p->l4 += ETH_HLEN;
	}
	eth.h_proto = skb->protocol;
	return bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0) ? 0 : to;
}

static __always_inline int turn_back(struct __sk_buff *skb, struct pkt *p)
{
	__u32 to = frame(skb, p);

	if (!to)
		return TCX_DROP;
	skb->mark |= MARK;
	return bpf_redirect(to, BPF_F_INGRESS);
}

/* Drop a packet as if it had been lost on the way: lo ignores frames for another
 * address. TCX_DROP would be reported to TCP, which would reduce its congestion
 * window, see net_xmit_eval().
 */
static __noinline int lose(struct __sk_buff *skb, struct pkt *p)
{
	const __u8 other = 2;

	if (!frame(skb, p) ||
	    bpf_skb_store_bytes(skb, 0, &other, sizeof(other), 0))
		return TCX_DROP;
	return bpf_redirect(LOOPBACK_IFINDEX, BPF_F_INGRESS);
}

/* Reject a packet immediately, with a response from its destination address. */
static __noinline int refuse(struct __sk_buff *skb, struct pkt *p, int kind)
{
	struct ip own = p->key.daddr;
	__u32 to;

	if (!answerable(skb, p))
		return TCX_DROP;
	to = frame(skb, p);
	if (!to || !(resets(p, kind) ? reset(skb, p) :
				       port_unreachable(skb, p, &own, false)))
		return TCX_DROP;
	return bpf_redirect(to, BPF_F_INGRESS);
}

/* Whether the sender is blocked. Used for traffic that is not routed. */
static __noinline bool shut(struct __sk_buff *skb, const struct pkt *p,
			    __u32 uid)
{
	__u32 rule;

	if (!nclosings)
		return false;
	rule = closes_either(uid, for_whom(bpf_get_socket_cookie(skb), uid), 0);
	return rule < RULE_MAX && closed(rule, &p->key) == OUT_REJECT;
}

/* Whether an app must not respond to an incoming connection. It may respond if
 * its own connections to the peer would be direct. Services of the system such
 * as adb are only blocked by a rule that names them.
 */
static __noinline bool unwelcome(const struct flow_key *key, __u32 uid,
				 __u32 for_uid)
{
	__u32 rule = closes_either(uid, for_uid, 0);
	__u8 out;

	if (uid % PER_USER < FIRST_APP &&
	    (rule >= RULE_MAX || !routes[rule].match))
		return false;
	if (rule < RULE_MAX)
		return closed(rule, key) == OUT_REJECT;
	judge(key, uid, for_uid, 0, &out);
	return way_of(out) == CHOICE_TURNS;
}

static __always_inline int pass(struct __sk_buff *skb)
{
	skb->tc_index = JUDGED;
	return TCX_NEXT;
}

static __always_inline void frag_key_of(struct frag_key *key,
					const struct pkt *p)
{
	__builtin_memset(key, 0, sizeof(*key));
	key->saddr = p->key.saddr;
	key->daddr = p->key.daddr;
	key->id = p->frag_id;
	key->proto = p->frag_proto;
}

/* Subsequent fragments are handled like the first one. */
static __noinline int fragment(struct __sk_buff *skb, struct pkt *p)
{
	struct frag_key key;
	__u8 *out;

	frag_key_of(&key, p);
	out = bpf_map_lookup_elem(&fragments, &key);
	if (!out) {
		count(STAT_FRAG_NO_FIRST);
		return TCX_DROP;
	}
	if (*out == OUT_REJECT)
		return TCX_DROP;
	return stays(*out) ? turn_back(skb, p) : pass(skb);
}

static __always_inline int send(struct __sk_buff *skb, struct pkt *p, int kind,
				__u8 out)
{
	struct frag_key key;

	if (kind == PKT_FIRST) {
		frag_key_of(&key, p);
		if (bpf_map_update_elem(&fragments, &key, &out, BPF_ANY)) {
			count(STAT_INSERT_FAILED);
			return TCX_DROP;
		}
	}
	if (refused(out))
		return refuse(skb, p, kind);
	return stays(out) ? turn_back(skb, p) : pass(skb);
}

/* Mark of the socket, which identifies its network, see Fwmark.h. The mark of
 * the packet cannot be used on mobile networks, because Qualcomm's rules in
 * mangle POSTROUTING have already replaced it.
 */
static __always_inline __u32 network_of(struct __sk_buff *skb)
{
	struct bpf_sock *sk = skb->sk;

	if (sk)
		sk = bpf_sk_fullsock(sk);
	return sk ? sk->mark : 0;
}

/* Record the client of a query for the relay. more: see judge(). */
static __noinline bool note_asker(struct __sk_buff *skb, const struct pkt *p,
				  __u32 uid, __u64 more)
{
	struct dns_query_key key = {
		.from = p->key.saddr,
		.to = p->key.daddr,
		.port = p->key.sport,
		.proto = p->key.proto,
	};
	struct query q = {
		.src.noted.state = NOTED_STATE(0, seconds()),
		.src.noted.source = WHO(uid),
		.src.bits = uid_bits(uid) | more,
		.mark = network_of(skb),
	};
	__be16 id;

	if (key.proto == IPPROTO_UDP) {
		if (bpf_skb_load_bytes(skb, p->l4 + UDP_HLEN, &id, sizeof(id)))
			return false;
		key.number = id;
	}
	if (!bpf_map_update_elem(&queries, &key, &q, BPF_ANY))
		return true;
	count(STAT_INSERT_FAILED);
	return false;
}

/* ---- TCP ---- */

/* For packets sent by the kernel after the app has closed its socket: whether
 * the peer is a local socket.
 */
static __noinline bool other_end_here(struct __sk_buff *skb,
				      const struct pkt *p)
{
	struct bpf_sock_tuple t = {};
	struct bpf_sock *sk;
	bool here;
	__u32 len;

	if (p->v6) {
		__builtin_memcpy(t.ipv6.saddr, &p->key.saddr, 16);
		__builtin_memcpy(t.ipv6.daddr, &p->key.daddr, 16);
		t.ipv6.sport = p->key.sport;
		t.ipv6.dport = p->key.dport;
		len = sizeof(t.ipv6);
	} else {
		t.ipv4.saddr = p->key.saddr.a[3];
		t.ipv4.daddr = p->key.daddr.a[3];
		t.ipv4.sport = p->key.sport;
		t.ipv4.dport = p->key.dport;
		len = sizeof(t.ipv4);
	}
	sk = bpf_skc_lookup_tcp(skb, &t, len, BPF_F_CURRENT_NETNS, 0);
	if (!sk)
		return false;
	here = sk->state != TCP_LISTEN;
	bpf_sk_release(sk);
	return here;
}

#define PORT_DOT 853

/* The first SYN of a DNS over TLS connection that would be rejected is dropped
 * instead. If the user has just entered a host name in Private DNS, the daemon
 * learns about it slightly later. A rejected connection would keep the system
 * from trying again for a minute, without name resolution in the meantime
 * (PrivateDnsConfiguration.cpp). The retransmission after one second is handled
 * according to the new setting. In automatic mode, nothing depends on this
 * connection.
 */
static __always_inline bool tries_encrypted(const struct flow_key *key,
					    __u32 uid)
{
	return uid == UID_DNS && key->dport == bpf_htons(PORT_DOT);
}

/* Pass the SYN to the daemon, which delivers it when the client has connected to
 * the server, see android/handshake.c. Until then, the app is not connected
 * either. If the event is lost, the app sends the SYN again. Returns false for a
 * SYN with data, TCP Fast Open.
 */
static __noinline bool announce(struct __sk_buff *skb, const struct pkt *p,
				__u8 out)
{
	__u32 len = skb->len - p->l3;
	struct syn *syn;

	/* two comparisons, otherwise the verifier does not know the minimum */
	if (len < sizeof(struct iphdr) + sizeof(struct tcphdr))
		return false;
	barrier_var(len);
	if (len > SYN_MAX)
		return false;
	syn = bpf_ringbuf_reserve(&syns, sizeof(*syn), 0);
	if (!syn) {
		count(STAT_INSERT_FAILED);
		return true;
	}
	syn->key = p->key;
	syn->mark = skb->mark | MARK;
	syn->len = len;
	syn->tcp = p->l4 - p->l3;
	syn->out = out;
	syn->v6 = p->v6;
	if (bpf_skb_load_bytes(skb, p->l3, syn->packet, len))
		bpf_ringbuf_discard(syn, 0);
	else
		bpf_ringbuf_submit(syn, 0);
	return true;
}

static __noinline int connects(struct __sk_buff *skb, struct pkt *p,
			       struct bpf_sock *sk, __u32 uid)
{
	struct choice c = { .config = cfg.id }, *there = NULL;
	struct flow_choice f = { .cookie = bpf_get_socket_cookie(skb),
				 .uid = uid };
	__u64 more = 0;
	bool early;
	__u8 out;
	int is;

	f.rule = RULE_MAX;
	f.for_uid = for_whom(f.cookie, uid);

	if (sk)
		there = bpf_sk_storage_get(&choices, sk, NULL, 0);
	if (there && there->forced) {
		c.forced = there->forced;
		out = c.forced - 1;
	} else {
		is = is_essential(skb, uid);
		if (is < 0)
			return TCX_DROP; /* wait for the retransmission */
		if (is) {
			c.is = CHOICE_IS_ESSENTIAL;
			more = essential;
		}
		f.rule = judge(&p->key, uid, f.for_uid, more, &out);
	}
	f.out = out;
	c.way = way_of(out);
	c.out = out;
	if (out == OUT_RELAY && !note_asker(skb, p, uid, more)) {
		count(STAT_QUERY_DROPPED);
		return TCX_DROP;
	}
	if (there) {
		*there = c;
	} else if (sk && !bpf_sk_storage_get(&choices, sk, &c,
					     BPF_SK_STORAGE_GET_F_CREATE)) {
		count(STAT_NO_STORAGE);
		return TCX_DROP;
	}
	early = out == OUT_REJECT && !there && tries_encrypted(&p->key, uid);
	if (!note(&p->key, &f) || early)
		return TCX_DROP;
	if (proxy(out) && !refused(out) && announce(skb, p, out))
		return lose(skb, p);
	return send(skb, p, PKT_WHOLE, out);
}

static __noinline int tcp(struct __sk_buff *skb, struct pkt *p, __u32 uid)
{
	struct choice begun_elsewhere = { .config = cfg.id,
					  .way = CHOICE_INBOUND };
	struct bpf_sock *sk = skb->sk;
	struct choice *c = NULL;
	__u8 flags = tcp_flags(skb, p);

	if (sk)
		sk = bpf_sk_fullsock(sk);
	if ((flags & (TCP_SYN | TCP_ACK)) == TCP_SYN)
		return connects(skb, p, sk, uid);
	if (flags & TCP_SYN)
		return unwelcome(&p->key, uid,
				 for_whom(bpf_get_socket_cookie(skb), uid)) ?
			       refuse(skb, p, PKT_WHOLE) :
			       pass(skb);
	if (sk)
		c = bpf_sk_storage_get(&choices, sk, NULL, 0);
	if (c)
		return c->way == CHOICE_TURNS ? turn_back(skb, p) : pass(skb);
	if (other_end_here(skb, p))
		return turn_back(skb, p);
	if (sk && sk->state != TCP_CLOSE && settled)
		bpf_sk_storage_get(&choices, sk, &begun_elsewhere,
				   BPF_SK_STORAGE_GET_F_CREATE);
	return pass(skb);
}

/* ---- traffic other than TCP and UDP ---- */

#define ICMP_ECHO 8
#define ICMPV6_ECHO_REQUEST 128

/* A packet encapsulated by a kernel tunnel keeps the socket of the inner
 * packet, but has the mark that netd assigned to the tunnel:
 * fillNlAttrXfrmOutputMark() in XfrmController.cpp. If Qualcomm's rules have
 * replaced the mark, the packet is routed like the inner one.
 */
static __always_inline bool of_tunnel(struct __sk_buff *skb)
{
	const __u32 all = MARK_CHOSEN | MARK_PROTECTED | MARK_SYSTEM;
	struct bpf_sock *sk = skb->sk;

	if (sk)
		sk = bpf_sk_fullsock(sk);
	return !sk || ((skb->mark & all) == all && skb->mark != sk->mark);
}

/* Ping, tunnels and raw sockets. They are allowed if the traffic of the sender
 * to this destination is direct.
 */
static __noinline int no_flow(struct __sk_buff *skb, struct pkt *p, int kind,
			      __u32 uid)
{
	__u32 for_uid = for_whom(bpf_get_socket_cookie(skb), uid);
	__u8 out;
	int is;

	if (of_tunnel(skb))
		return send(skb, p, kind, OUT_LOCAL);
	is = is_essential(skb, uid);
	if (is < 0)
		return TCX_DROP;
	judge(&p->key, uid, for_uid, is ? essential : 0, &out);
	return send(skb, p, kind,
		    way_of(out) == CHOICE_LEAVES ? OUT_LOCAL : OUT_REJECT);
}

/* Packets that the kernel sends to maintain the link are always allowed:
 * neighbour discovery, multicast membership, ICMP errors.
 */
static __always_inline bool of_kernel(struct __sk_buff *skb,
				      const struct pkt *p, __u32 uid)
{
	__be16 off;
	__u8 type;

	switch (p->key.proto) {
	case 0:
	case IPPROTO_IGMP:
		return true;
	case IPPROTO_ICMP:
	case IPPROTO_ICMPV6:
		/* only the first fragment contains the type */
		if (!p->v6 && !bpf_skb_load_bytes(skb, p->l3 + 6, &off, 2) &&
		    off & bpf_htons(0x1fff))
			return !uid;
		return bpf_skb_load_bytes(skb, p->l4, &type, sizeof(type)) ||
		       type != (p->v6 ? ICMPV6_ECHO_REQUEST : ICMP_ECHO);
	default:
		return false;
	}
}

#pragma clang attribute push(__attribute__((preserve_access_index)), \
			     apply_to = record)
struct sock_common___other_end {
	__be32 skc_daddr;
	__be16 skc_dport;
	struct in6_addr skc_v6_daddr;
	struct {
		__s64 counter;
	} skc_cookie;
};

struct sock___marked {
	__u32 sk_mark;
};

struct sock___owned {
	struct {
		__u32 val;
	} sk_uid;
	int sk_err;
};

#pragma clang attribute pop

/* ---- UDP ---- */

/* Socket a datagram belongs to: none, that of the packet, or another one. */
enum { NOBODYS, OWN, OF_ANOTHER };
struct sender {
	__u64 cookie;
	__u32 uid;
	__u32 is;
};

#define AF_PACKET 17

/* Encapsulation in UDP, as used for IPsec with Wi-Fi calling, uses the port of
 * the socket of the key exchange. Its packets are routed like those of that
 * socket.
 */
static __noinline void sender_of(struct __sk_buff *skb, const struct pkt *p,
				 __u32 uid, struct sender *who)
{
	struct bpf_sock_tuple t = {};
	struct bpf_sock *sk = skb->sk;
	const void *at;
	__u32 len;

	who->cookie = 0;
	who->uid = uid;
	who->is = NOBODYS;
	if (sk)
		sk = bpf_sk_fullsock(sk);
	if (sk && sk->family == AF_PACKET)
		return;
	if (sk && sk->protocol == IPPROTO_UDP &&
	    sk->src_port == bpf_ntohs(p->key.sport)) {
		who->cookie = bpf_get_socket_cookie(skb);
		who->is = OWN;
		return;
	}
	if (p->v6) {
		__builtin_memcpy(t.ipv6.saddr, &p->key.daddr, 16);
		__builtin_memcpy(t.ipv6.daddr, &p->key.saddr, 16);
		t.ipv6.sport = p->key.dport;
		t.ipv6.dport = p->key.sport;
		len = sizeof(t.ipv6);
	} else {
		t.ipv4.saddr = p->key.daddr.a[3];
		t.ipv4.daddr = p->key.saddr.a[3];
		t.ipv4.sport = p->key.dport;
		t.ipv4.dport = p->key.sport;
		len = sizeof(t.ipv4);
	}
	sk = bpf_sk_lookup_udp(skb, &t, len, BPF_F_CURRENT_NETNS, 0);
	if (!sk)
		return;
	/* Only the fields of struct bpf_sock can be read from a socket returned
	 * by a lookup. Other fields are read through its address, which is
	 * valid until the release.
	 */
	bpf_probe_read_kernel(&at, sizeof(at), &sk);
	who->uid = app_of(BPF_CORE_READ((struct sock___owned *)at, sk_uid.val));
	who->cookie = BPF_CORE_READ((struct sock_common___other_end *)at,
				    skc_cookie.counter);
	who->is = OF_ANOTHER;
	bpf_sk_release(sk);
}

/* Select the outbound for the first datagram of a flow. Returns false if it
 * cannot be determined yet.
 */
static __always_inline bool choose(struct __sk_buff *skb, const struct pkt *p,
				   const struct sender *who,
				   struct flow_choice *made)
{
	struct bpf_sock *sk = who->is == OWN ? skb->sk : NULL;
	struct choice *c = NULL;
	__u64 more = 0;
	int is;

	if (sk)
		sk = bpf_sk_fullsock(sk);
	made->for_uid = for_whom(made->cookie, made->uid);
	if (sk)
		c = bpf_sk_storage_get(&choices, sk, NULL, 0);
	if (c && c->forced) {
		made->out = c->forced - 1;
		return true;
	}
	is = is_essential(skb, made->uid);
	if (is < 0)
		return false;
	if (is) {
		made->is = CHOICE_IS_ESSENTIAL;
		more = essential;
	}
	made->rule = judge(&p->key, made->uid, made->for_uid,
			   content_bits(skb, p) | more, &made->out);
	return true;
}

/* Initial packet of a QUIC connection of any version, on any port: RFC 8999
 * 5.1, minimum length in RFC 9000 14.1. A QUIC server has to respond to it,
 * unlike for other UDP traffic.
 */
#define QUIC_LONG 0xc0
#define QUIC_FIRST 1200

static __always_inline bool begins_quic(struct __sk_buff *skb,
					const struct pkt *p)
{
	struct {
		__u8 first;
		__u8 version[4];
	} h;

	return skb->len >= p->l4 + UDP_HLEN + QUIC_FIRST &&
	       !bpf_skb_load_bytes(skb, p->l4 + UDP_HLEN, &h, sizeof(h)) &&
	       (h.first & QUIC_LONG) == QUIC_LONG &&
	       (h.version[0] | h.version[1] | h.version[2] | h.version[3]);
}

/* The app has sent again without having received a response. The state of the
 * server is checked now, because it may have changed when the result is
 * evaluated.
 */
static __always_inline void ask_again(struct flow_choice *f, __u32 now)
{
	struct server_health *h;
	__u32 zero = 0;

	if (now - f->began < AGAIN_AFTER)
		return;
	f->is |= CHOICE_IS_AGAIN;
	h = bpf_map_lookup_elem(&health, &zero);
	if (h && (h->answered_quic / TICKS > f->began ||
		  h->answered / TICKS > f->began))
		f->is |= CHOICE_IS_ALONE;
}

static __noinline int udp(struct __sk_buff *skb, struct pkt *p, int kind,
			  const struct sender *who)
{
	__u32 uid = who->uid;
	struct flow_choice *f,
		made = { .cookie = who->cookie, .uid = uid, .rule = RULE_MAX };
	__u32 now = since_start();
	__u64 more = 0;
	__u8 out;

	f = bpf_map_lookup_elem(&flows, &p->key);
	if (f && f->cookie == made.cookie && f->config == cfg.id &&
	    f->uid == uid && now - f->seen <= UDP_IDLE) {
		out = f->out;
		if (f->is & CHOICE_IS_ESSENTIAL)
			more = essential;
		if (f->seen != now)
			f->seen = now;
		if (f->is & CHOICE_IS_QUIC && !f->heard)
			ask_again(f, now);
	} else {
		if (!choose(skb, p, who, &made))
			return TCX_DROP; /* wait for the next datagram */
		if (made.is)
			more = essential;
		if (proxy(made.out) && begins_quic(skb, p))
			made.is |= CHOICE_IS_QUIC;
		if (!note(&p->key, &made))
			return TCX_DROP;
		out = made.out;
	}
	if (out == OUT_RELAY && !note_asker(skb, p, uid, more)) {
		count(STAT_QUERY_DROPPED);
		return TCX_DROP;
	}
	return send(skb, p, kind, out);
}

/* ---- uplinks ---- */

/* Whether this is an ICMP error about a packet that a proxy has sent to an app.
 * It would otherwise be sent to the address the proxy responded for.
 */
static __noinline bool tells_of_proxy(struct __sk_buff *skb,
				      const struct pkt *p)
{
	struct flow_choice *f;
	struct flow_key key;
	struct pkt about;

	if (!icmp_error(skb, p, &about))
		return false;
	flow_reverse(&key, &about.key);
	f = bpf_map_lookup_elem(&flows, &key);
	return f && stays(f->out);
}

static __always_inline int egress(struct __sk_buff *skb, __u32 l3)
{
	struct sender who;
	bool kernel;
	__u32 uid;
	struct pkt p;
	int kind;

	/* forwarded or already processed */
	if (skb->ingress_ifindex || skb->tc_index == JUDGED)
		return TCX_NEXT;
	kind = parse(skb, l3, &p);
	if (kind == PKT_BAD) {
		count(STAT_MALFORMED);
		return TCX_DROP;
	}
	uid = app_of(bpf_get_socket_uid(skb));
	if (kind == PKT_OTHER) {
		kernel = of_kernel(skb, &p, uid);
		if (!kernel && shut(skb, &p, uid))
			return refuse(skb, &p, kind);
		if (kernel || own(&p.key.daddr))
			return tells_of_proxy(skb, &p) ? TCX_DROP : TCX_NEXT;
		return no_flow(skb, &p, kind, uid);
	}
	/* The client sends to its server from a local address, and to apps from
	 * the address of their peer. The latter only get here if the address of
	 * the app has been removed.
	 */
	if (by_client(uid))
		return bpf_map_lookup_elem(&local_addrs, &p.key.saddr) ?
			       pass(skb) :
			       TCX_DROP;
	if (own(&p.key.daddr)) {
		if (!shut(skb, &p, uid))
			return pass(skb);
		return kind == PKT_REST ? TCX_DROP : refuse(skb, &p, kind);
	}
	if (kind == PKT_REST)
		return fragment(skb, &p);
	if (p.key.proto == IPPROTO_TCP)
		return tcp(skb, &p, uid);
	sender_of(skb, &p, uid, &who);
	return who.is ? udp(skb, &p, kind, &who) : no_flow(skb, &p, kind, uid);
}

/* Wi-Fi: packets with an Ethernet header. */
SEC("tcx/egress")
int uplink_ether(struct __sk_buff *skb)
{
	return egress(skb, ETH_HLEN);
}

/* mobile network: packets without a link layer header */
SEC("tcx/egress")
int uplink_ip(struct __sk_buff *skb)
{
	return egress(skb, 0);
}

/* ---- local addresses ---- */

/* Whether the socket of an app is connected to a peer that does not see the
 * address of this phone. A decision only exists after the first packet.
 */
static __noinline bool leaves_elsewhere(struct bpf_sock_addr *ctx,
					const struct ip *local)
{
	struct flow_key key = { .saddr = *local };
	struct bpf_sock *sk = ctx->sk;
	struct choice *c;
	const void *at;
	__u32 uid;
	__u8 out;

	if (!sk || !sk->dst_port)
		return false;
	bpf_probe_read_kernel(&at, sizeof(at), &sk);
	uid = app_of(BPF_CORE_READ((struct sock___owned *)at, sk_uid.val));
	if (uid % PER_USER < FIRST_APP || by_client(uid))
		return false;
	c = bpf_sk_storage_get(&choices, sk, NULL, 0);
	if (c && !c->forced)
		return c->way == CHOICE_TURNS;
	if (c)
		return way_of(c->forced - 1) == CHOICE_TURNS;
	if (essential && for_other_network(uid, sk->mark, sk->bound_dev_if))
		return false;
	if (is_v4(local))
		map4(&key.daddr, sk->dst_ip4);
	else
		ctx_load_ip6(key.daddr.a, sk->dst_ip6);
	key.sport = bpf_htons(sk->src_port);
	key.dport = sk->dst_port;
	key.proto = sk->protocol;
	if (own(&key.daddr))
		return false;
	judge(&key, uid, for_whom(bpf_get_socket_cookie(ctx), uid), 0, &out);
	return way_of(out) == CHOICE_TURNS;
}

/* Browsers connect a UDP socket to find the default address, and WebRTC passes
 * it on to websites and peers. For proxied traffic, getsockname() returns the
 * unspecified address, which WebRTC does not pass on.
 *
 * Browsers then bind another socket to the result. In Firefox, this includes the
 * port, which is still in use for all addresses. So the port is 0 for UDP.
 */
static __always_inline void hide_port(struct bpf_sock_addr *ctx)
{
	if (ctx->protocol == IPPROTO_UDP)
		ctx->user_port = 0;
}

SEC("cgroup/getsockname4")
int own_address4(struct bpf_sock_addr *ctx)
{
	struct ip local;

	map4(&local, ctx->user_ip4);
	if (!leaves_elsewhere(ctx, &local))
		return 1;
	ctx->user_ip4 = 0;
	hide_port(ctx);
	return 1;
}

SEC("cgroup/getsockname6")
int own_address6(struct bpf_sock_addr *ctx)
{
	struct ip local;

	ctx_load_ip6(local.a, ctx->user_ip6);
	if (!leaves_elsewhere(ctx, &local))
		return 1;
	/* an IPv4 address remains one */
	if (!is_v4(&local)) {
		ctx->user_ip6[0] = 0;
		ctx->user_ip6[1] = 0;
		ctx->user_ip6[2] = 0;
	}
	ctx->user_ip6[3] = 0;
	hide_port(ctx);
	return 1;
}

/* ---- responses from proxies ---- */

/* An app has received a response. Earlier connections without a response are
 * ignored, regardless of the protocol: with RFC 9114 3.1, apps fall back to TCP
 * if UDP is blocked.
 */
static __always_inline void heard_by(__u32 uid, __u32 at)
{
	const struct trouble *t = bpf_map_lookup_elem(&troubles, &uid);
	const __u32 *was = bpf_map_lookup_elem(&heard, &uid);

	if (!was || (__s32)(at - *was) > 0)
		bpf_map_update_elem(&heard, &uid, &at, BPF_ANY);
	if (t && (__s32)(at - t->last) >= 0)
		bpf_map_delete_elem(&troubles, &uid);
}

/* Record responses to QUIC. For TCP, the socket has this information. Responses
 * are sent by the client to the apps through lo, together with all other
 * proxied traffic, so TCP is skipped first.
 */
SEC("tcx/egress")
int proxy_answers(struct __sk_buff *skb)
{
	bool v6 = skb->protocol == bpf_htons(ETH_P_IPV6);
	__u32 now = since_start(), zero = 0, at;
	struct server_health *h;
	struct flow_choice *f;
	struct flow_key key;
	struct pkt p;
	__u8 proto;
	int kind;

	at = ETH_HLEN + (v6 ? offsetof(struct ipv6hdr, nexthdr) :
			      offsetof(struct iphdr, protocol));
	if (bpf_skb_load_bytes(skb, at, &proto, sizeof(proto)) ||
	    proto != IPPROTO_UDP)
		return TCX_NEXT;
	kind = parse(skb, ETH_HLEN, &p);
	if (kind != PKT_WHOLE && kind != PKT_FIRST)
		return TCX_NEXT;
	flow_reverse(&key, &p.key);
	f = bpf_map_lookup_elem(&flows, &key);
	if (!f || !(f->is & CHOICE_IS_QUIC) || f->heard == now)
		return TCX_NEXT;
	f->heard = now;
	h = bpf_map_lookup_elem(&health, &zero);
	if (h)
		h->answered_quic = ticks_now();
	heard_by(f->for_uid ?: f->uid, ticks_now());
	return TCX_NEXT;
}

/* ---- socket lookup ---- */

/* Traffic that is not routed by the programs reaches local listeners, except
 * the ports of the proxies and the relay, which appear to be closed.
 */
static __always_inline int to_others(struct bpf_sk_lookup *ctx)
{
	__u32 place = SOCKET_OF(OUT_RELAY, ctx->protocol == IPPROTO_UDP);
	__u16 port = ctx->local_port;
	struct bpf_sock *sk;
	bool own;

	if (bpf_map_lookup_elem(&proxy_ports, &port))
		return SK_DROP;
	sk = bpf_map_lookup_elem(&proxy_socks, &place);
	if (!sk)
		return SK_PASS;
	own = sk->src_port == port;
	bpf_sk_release(sk);
	return own ? SK_DROP : SK_PASS;
}

SEC("sk_lookup")
int to_socket(struct bpf_sk_lookup *ctx)
{
	__be32 remote4 = ctx->remote_ip4, local4 = ctx->local_ip4;
	bool datagram = ctx->protocol == IPPROTO_UDP, there;
	__u16 port = ctx->local_port;
	struct flow_key key = {};
	struct flow_choice *f;
	struct bpf_sock *sk;
	long err = -EINVAL;
	__u32 place;

	key.saddr.a[0] = ctx->remote_ip6[0];
	key.saddr.a[1] = ctx->remote_ip6[1];
	key.saddr.a[2] = ctx->remote_ip6[2];
	key.saddr.a[3] = ctx->remote_ip6[3];
	key.daddr.a[0] = ctx->local_ip6[0];
	key.daddr.a[1] = ctx->local_ip6[1];
	key.daddr.a[2] = ctx->local_ip6[2];
	key.daddr.a[3] = ctx->local_ip6[3];
	if (ctx->family == AF_INET) {
		map4(&key.saddr, remote4);
		map4(&key.daddr, local4);
	}
	/* frame() redirects link-local destinations to their own interface */
	there = link_local(&key.daddr);
	if (there ? ctx->ingress_ifindex == LOOPBACK_IFINDEX :
		    ctx->ingress_ifindex != LOOPBACK_IFINDEX ||
			    addr_is_local(&key.daddr))
		return to_others(ctx);
	key.sport = ctx->remote_port;
	key.dport = bpf_htons(port);
	key.proto = ctx->protocol;
	f = bpf_map_lookup_elem(&flows, &key);
	if (there && (!f || f->out != OUT_RELAY))
		return to_others(ctx);
	if (!f || f->config != cfg.id || f->out > OUT_RELAY) {
		count(STAT_NO_FLOW);
		return SK_DROP;
	}
	place = SOCKET_OF(f->out, datagram);
	sk = bpf_map_lookup_elem(&proxy_socks, &place);
	if (sk) {
		err = bpf_sk_assign(ctx, sk, 0);
		bpf_sk_release(sk);
	}
	if (err) {
		count(STAT_NO_PROXY);
		return SK_DROP;
	}
	return SK_PASS;
}

/* Register a listening socket of the client. This is done by an iterator,
 * because the daemon does not have the descriptors of the client.
 */
static __always_inline void take_socket(struct sock_common *skc, __u32 uid,
					bool datagram)
{
	__u16 port = skc->skc_num;
	__u8 *out = bpf_map_lookup_elem(&proxy_ports, &port);
	struct in6_addr at;
	__u32 place;

	if (!out || !by_client(uid) || skc->skc_family != AF_INET6)
		return;
	at = skc->skc_v6_rcv_saddr;
	if (at.s6_addr32[0] | at.s6_addr32[1] | at.s6_addr32[2] |
	    at.s6_addr32[3])
		return;
	place = SOCKET_OF(*out, datagram);
	if (bpf_map_update_elem(&proxy_socks, &place, skc, BPF_ANY))
		count(STAT_INSERT_FAILED);
	else
		__sync_fetch_and_add(&registered, 1);
}

SEC("iter/udp")
int client_udp(struct bpf_iter__udp *ctx)
{
	struct udp_sock *sk = ctx->udp_sk;

	if (sk)
		take_socket(&sk->inet.sk.__sk_common, ctx->uid, true);
	return 0;
}

SEC("iter/tcp")
int client_tcp(struct bpf_iter__tcp *ctx)
{
	struct sock_common *skc = ctx->sk_common;

	if (skc && skc->skc_state == TCP_LISTEN)
		take_socket(skc, ctx->uid, false);
	return 0;
}

/* ---- existing connections ---- */

static __always_inline void other_end(struct flow_key *key,
				      struct sock_common *skc)
{
	struct sock_common___other_end *there = (void *)skc;
	struct in6_addr at;

	__builtin_memset(key, 0, sizeof(*key));
	if (skc->skc_family == AF_INET) {
		map4(&key->daddr, there->skc_daddr);
	} else {
		at = there->skc_v6_daddr;
		__builtin_memcpy(&key->daddr, &at, sizeof(at));
	}
	key->dport = there->skc_dport;
	key->proto = IPPROTO_TCP;
}

static __always_inline __u32 for_whom_sock(struct sock_common *skc, __u32 uid)
{
	struct sock_common___other_end *there = (void *)skc;

	return for_whom(there->skc_cookie.counter, uid);
}

#pragma clang attribute push(__attribute__((preserve_access_index)), \
			     apply_to = record)
struct seq_file;
struct bpf_iter_meta___seq {
	struct seq_file *seq;
};

struct bpf_iter__tcp___seq {
	struct bpf_iter_meta___seq *meta;
	struct sock_common *sk_common;
	__u32 uid;
};

struct bpf_iter__udp___seq {
	struct bpf_iter_meta___seq *meta;
	struct udp_sock *udp_sk;
};

struct sock_common___this_end {
	__be32 skc_rcv_saddr;
	__u16 skc_num;
	int skc_bound_dev_if;
	struct in6_addr skc_v6_rcv_saddr;
};

#pragma clang attribute pop

/* BPF programs can only close a socket with a kfunc, which has no stable
 * interface. Instead, this passes a SOCK_DESTROY request to the daemon. The
 * kernel compares the cookie, so that no other socket is closed. Sockets that
 * do not fit into the buffer are found by the next run.
 */
static __always_inline void end(struct bpf_iter_meta___seq *meta,
				struct sock_common *skc, __u8 proto)
{
	struct sock_common___this_end *here = (void *)skc;
	struct sock_common___other_end *there = (void *)skc;
	struct inet_diag_req_v2 this = {
		.sdiag_family = skc->skc_family,
		.sdiag_protocol = proto,
		.idiag_states = ~0U,
		.id.idiag_sport = bpf_htons(here->skc_num),
		.id.idiag_dport = there->skc_dport,
		.id.idiag_if = here->skc_bound_dev_if,
	};
	__u64 cookie = bpf_get_socket_cookie(skc);
	struct in6_addr at;

	if (skc->skc_family == AF_INET) {
		this.id.idiag_src[0] = here->skc_rcv_saddr;
		this.id.idiag_dst[0] = there->skc_daddr;
	} else {
		at = here->skc_v6_rcv_saddr;
		__builtin_memcpy(this.id.idiag_src, &at, sizeof(at));
		at = there->skc_v6_daddr;
		__builtin_memcpy(this.id.idiag_dst, &at, sizeof(at));
	}
	this.id.idiag_cookie[0] = cookie;
	this.id.idiag_cookie[1] = cookie >> 32;
	bpf_seq_write(meta->seq, &this, sizeof(this));
}

/* Close an incoming connection if the app is blocked now. */
static __always_inline void end_closed(struct bpf_iter__tcp___seq *ctx,
				       struct tcp_sock *sk,
				       const struct flow_key *key, __u32 uid)
{
	struct sock_common *skc = (void *)sk;

	if (!own(&key->daddr) && unwelcome(key, uid, for_whom_sock(skc, uid)))
		end(ctx->meta, skc, IPPROTO_TCP);
}

/* Also true if unknown, when nothing has been received yet. */
static __always_inline bool on_uplink(struct tcp_sock *sk)
{
	__u32 ifindex = sk->inet_conn.icsk_inet.sk.sk_rx_dst_ifindex;

	return !ifindex || bpf_map_lookup_elem(&uplinks, &ifindex);
}

/* Whether system(essential) matches an existing connection. This was recorded
 * if its first packet was processed.
 */
static __always_inline __u64 essential_sock(struct tcp_sock *sk, __u32 uid,
					    const struct choice *was)
{
	struct sock *base = &sk->inet_conn.icsk_inet.sk;
	struct sock___marked *marked = (void *)base;

	if (was && was->is & CHOICE_IS_ESSENTIAL)
		return essential;
	return for_other_network(uid, marked->sk_mark,
				 base->sk_rx_dst_ifindex) > 0 ?
		       essential :
		       0;
}

static __always_inline bool is_open(__u8 state)
{
	return state != TCP_TIME_WAIT && state != TCP_CLOSE &&
	       state != TCP_NEW_SYN_RECV;
}

/* was: decision of the previous configuration, or NULL */
static __always_inline void choose_again(struct bpf_iter__tcp___seq *ctx,
					 struct tcp_sock *sk,
					 const struct flow_key *key, __u32 uid,
					 struct choice *was)
{
	struct choice now = { .config = cfg.id };
	struct sock_common *skc = (void *)sk;
	__u16 port = skc->skc_num;
	__u64 more;
	__u8 out;

	/* not connected to a proxy yet, the next SYN is routed again */
	if (was && was->way == CHOICE_TURNS && skc->skc_state == TCP_SYN_SENT)
		return;
	if (!was && listening[port >> 6] & 1ull << (port & 63)) {
		now.way = CHOICE_INBOUND;
		end_closed(ctx, sk, key, uid);
	} else {
		more = essential_sock(sk, uid, was);
		if (more)
			now.is = CHOICE_IS_ESSENTIAL;
		judge(key, uid, for_whom_sock(skc, uid), more, &out);
		now.way = way_of(out);
		now.out = out;
	}
	if (now.way == CHOICE_TURNS || (was && was->way == CHOICE_TURNS))
		end(ctx->meta, skc, IPPROTO_TCP);
	else if (was)
		*was = now;
	else
		bpf_sk_storage_get(&choices, sk, &now,
				   BPF_SK_STORAGE_GET_F_CREATE);
}

/* Process existing connections with a new configuration. The iterator returns
 * listening sockets first. Connections to a listening port are incoming.
 * Outgoing connections are closed if they are not direct now, or were not
 * direct before, so that the app reconnects.
 */
SEC("iter/tcp")
int settle(struct bpf_iter__tcp___seq *ctx)
{
	struct sock_common *skc = ctx->sk_common;
	__u32 uid = app_of(ctx->uid);
	struct tcp_sock *sk;
	struct flow_key key;
	struct choice *was;
	__u16 port;

	if (!skc || (skc->skc_family != AF_INET && skc->skc_family != AF_INET6))
		return 0;
	port = skc->skc_num;
	if (skc->skc_state == TCP_LISTEN) {
		__sync_fetch_and_or(&listening[port >> 6], 1ull << (port & 63));
		return 0;
	}
	if (!is_open(skc->skc_state) || by_client(uid))
		return 0;
	sk = bpf_skc_to_tcp_sock(skc);
	if (!sk)
		return 0;
	was = bpf_sk_storage_get(&choices, sk, NULL, 0);
	if (was && was->config == cfg.id)
		return 0;
	if (was && was->way == CHOICE_INBOUND) {
		other_end(&key, skc);
		end_closed(ctx, sk, &key, uid);
		return 0;
	}
	/* the interface is unknown until the peer has responded */
	if (!was && skc->skc_state != TCP_SYN_SENT && !on_uplink(sk))
		return 0;
	other_end(&key, skc);
	if (!own(&key.daddr))
		choose_again(ctx, sk, &key, uid, was);
	return 0;
}

static __noinline bool has_changed(__u32 uid)
{
	__u32 all = CHANGED_ALL(uid % PER_USER), one = CHANGED_ONE(uid);

	return bpf_map_lookup_elem(&changed, &all) ||
	       bpf_map_lookup_elem(&changed, &one);
}

/* Process existing connections after the conditions of some apps have changed,
 * with the same rules. Only connections of these apps with a different outbound
 * are closed. Proxied connections can continue, because the client keeps
 * running.
 */
SEC("iter/tcp")
int settle_apps(struct bpf_iter__tcp___seq *ctx)
{
	struct sock_common *skc = ctx->sk_common;
	__u32 uid = app_of(ctx->uid), for_uid;
	struct flow_key key;
	struct tcp_sock *sk;
	struct choice *was;
	__u8 out;

	if (!skc)
		return 0;
	for_uid = for_whom_sock(skc, uid);
	if (!has_changed(uid) && (!for_uid || !has_changed(for_uid)))
		return 0;
	sk = bpf_skc_to_tcp_sock(skc);
	if (!sk)
		return 0;
	was = bpf_sk_storage_get(&choices, sk, NULL, 0);
	other_end(&key, skc);
	/* no state: incoming, and not answered by the app yet */
	if (!was || was->way == CHOICE_INBOUND) {
		if (was || on_uplink(sk))
			end_closed(ctx, sk, &key, uid);
		return 0;
	}
	/* rejected during the handshake: the next SYN is routed again */
	if (was->forced || was->out == OUT_RELAY ||
	    (was->out == OUT_REJECT && skc->skc_state == TCP_SYN_SENT))
		return 0;
	judge(&key, uid, for_uid, essential_sock(sk, uid, was), &out);
	if (out != was->out)
		end(ctx->meta, skc, IPPROTO_TCP);
	return 0;
}

/* Closes connected UDP sockets that are rejected now, so that the app receives
 * the error immediately. If the error is only returned when sending, Chromium
 * waits 10 seconds for another network, see
 * QuicChromiumClientSession::MigrateSessionOnWriteError(). Destinations that were
 * already rejected have no flow.
 */
SEC("iter/udp")
int settle_udp(struct bpf_iter__udp___seq *ctx)
{
	struct udp_sock *sk = ctx->udp_sk;
	struct sock_common___this_end *here;
	struct sock_common *skc;
	struct flow_choice *f;
	struct flow_key key;
	struct in6_addr at;
	__u8 out;

	if (!sk)
		return 0;
	skc = &sk->inet.sk.__sk_common;
	if (skc->skc_state != BPF_TCP_ESTABLISHED)
		return 0;
	here = (void *)skc;
	other_end(&key, skc);
	key.proto = IPPROTO_UDP;
	if (skc->skc_family == AF_INET) {
		map4(&key.saddr, here->skc_rcv_saddr);
	} else {
		at = here->skc_v6_rcv_saddr;
		__builtin_memcpy(&key.saddr, &at, sizeof(at));
	}
	key.sport = bpf_htons(here->skc_num);
	f = bpf_map_lookup_elem(&flows, &key);
	if (!f || f->cookie != bpf_get_socket_cookie(skc) ||
	    f->out == OUT_RELAY)
		return 0;
	judge(&key, f->uid, f->for_uid,
	      f->is & CHOICE_IS_ESSENTIAL ? essential : 0, &out);
	if (out == OUT_REJECT)
		end(ctx->meta, skc, IPPROTO_UDP);
	return 0;
}

/* Close proxied connections before the programs are detached. Otherwise their
 * packets would be sent to the real destination.
 */
SEC("iter/tcp")
int end_proxied(struct bpf_iter__tcp___seq *ctx)
{
	struct sock_common *skc = ctx->sk_common;
	struct tcp_sock *sk = skc ? bpf_skc_to_tcp_sock(skc) : NULL;
	struct choice *was;

	if (!sk)
		return 0;
	was = bpf_sk_storage_get(&choices, sk, NULL, 0);
	if (was && was->way == CHOICE_TURNS)
		end(ctx->meta, skc, IPPROTO_TCP);
	return 0;
}

/* ---- data for the app ---- */

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, RULE_MAX);
	__type(key, __u32);
	__type(value, struct route_text);
} route_texts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct in_use);
} in_use SEC(".maps");

#pragma clang attribute push(__attribute__((preserve_access_index)), \
			     apply_to = record)
struct sock_common___flags {
	unsigned long skc_flags;
};

enum sock_flags___ends {
	SOCK_DONE___ends = 1,
};

struct inet_connection_sock___waits {
	__u8 icsk_retransmits;
	struct {
		__u32 lrcvtime;
	} icsk_ack;
};

struct tcp_sock___counts {
	__u64 bytes_received;
	__u64 bytes_acked;
	__u32 lsndtime;
};

#pragma clang attribute pop

/* ticks since a time in jiffies */
static __always_inline __u32 ticks_from(__u32 jiffies)
{
	return (__u64)((__u32)bpf_jiffies64() - jiffies) * TICKS / CONFIG_HZ;
}

/* Whether any payload was received. A FIN also increases bytes_received, before
 * the state changes, see tcp_data_queue(). SOCK_DONE is only set by tcp_fin().
 */
static __always_inline bool answered(struct tcp_sock *sk)
{
	struct tcp_sock___counts *tp = (void *)sk;
	struct sock_common___flags *skc = (void *)sk;
	__u32 done =
		bpf_core_enum_value(enum sock_flags___ends, SOCK_DONE___ends);

	return tp->bytes_received > (skc->skc_flags >> done & 1);
}

static __always_inline bool to_server(const struct flow_key *key)
{
	__u32 i;

	for (i = 0; i < OUT_MAX; i++)
		if (server_ports_of[i] && server_ports_of[i] == key->dport)
			return !addr_is_local(&key->daddr);
	return false;
}

/* Update server_health from a connection of the client to a server. state:
 * current state, or the previous one if it is closing. gone: it was closed by
 * the peer or failed.
 */
static __always_inline void look_at_server(struct tcp_sock *sk, int state,
					   bool gone)
{
	struct inet_connection_sock___waits *icsk = (void *)sk;
	struct tcp_sock___counts *tp = (void *)sk;
	struct sock___owned *owned = (void *)sk;
	__u32 zero = 0, now = ticks_now(), at;
	struct flow_key key;
	struct server_health *h;

	if (owned->sk_uid.val != cfg.client_uid)
		return;
	other_end(&key, &sk->inet_conn.icsk_inet.sk.__sk_common);
	h = bpf_map_lookup_elem(&health, &zero);
	if (!h || !to_server(&key))
		return;
	if (state == TCP_SYN_SENT) {
		if (icsk->icsk_retransmits || gone)
			h->unreachable = now;
	} else if (answered(sk)) {
		at = now - ticks_from(icsk->icsk_ack.lrcvtime);
		if ((__s32)(at - h->answered) > 0)
			h->answered = at;
		if (h->answered >= h->silent)
			h->nsilent = 0;
	} else if (tp->bytes_acked > 1 &&
		   (gone || ticks_from(tp->lsndtime) >= ANSWER_WITHIN)) {
		h->silent = now;
		h->nsilent++;
	}
}

/* Count a connection of an app without a response. asked: time of the last data
 * sent. Connections are not processed in the order of this time.
 */
static __always_inline void count_trouble(__u32 uid, const struct ip *to,
					  __u32 asked,
					  const struct server_health *h)
{
	const struct trouble *was = bpf_map_lookup_elem(&troubles, &uid);
	const __u32 *last = bpf_map_lookup_elem(&heard, &uid);
	const bool counts = answered_after(h->answered, asked);
	struct trouble new = {
		.began = asked,
		.last = asked,
		.count = counts,
		.open = !counts,
		.to = *to,
	};

	if (last && (__s32)(*last - asked) >= 0)
		return;
	if (was) {
		new.count += was->count + trouble_counts(was, h->answered);
		if (was->count || trouble_counts(was, h->answered))
			new.began = was->began;
		new.several = was->several || !same_ip(&was->to, to);
		if ((__s32)(asked - was->last) < 0) {
			new.last = was->last;
			new.open = was->open &&
				   !trouble_counts(was, h->answered);
			new.to = was->to;
		}
	}
	bpf_map_update_elem(&troubles, &uid, &new, BPF_ANY);
}

/* Update the troubles of an app from one of its proxied connections, see
 * look_at_server().
 */
static __always_inline void look_at_app(struct tcp_sock *sk, bool gone)
{
	struct sock_common *skc = &sk->inet_conn.icsk_inet.sk.__sk_common;
	struct inet_connection_sock___waits *icsk = (void *)sk;
	struct tcp_sock___counts *tp = (void *)sk;
	__u32 uid = app_of(((struct sock___owned *)sk)->sk_uid.val), zero = 0;
	__u32 since;
	struct flow_key key;
	struct choice *c;
	struct server_health *h;

	c = bpf_sk_storage_get(&choices, sk, NULL, 0);
	if (!c || c->way != CHOICE_TURNS || c->forced || !proxy(c->out))
		return;
	uid = for_whom_sock(skc, uid) ?: uid;
	if (answered(sk)) {
		heard_by(uid,
			 ticks_now() - ticks_from(icsk->icsk_ack.lrcvtime));
		return;
	}
	since = ticks_from(tp->lsndtime);
	if (c->is & CHOICE_IS_COUNTED || tp->bytes_acked <= 1 ||
	    (!gone && since < TROUBLE_WITHIN))
		return;
	h = bpf_map_lookup_elem(&health, &zero);
	if (!h)
		return;
	c->is |= CHOICE_IS_COUNTED;
	other_end(&key, skc);
	count_trouble(uid, &key.daddr, ticks_now() - since, h);
}

#define TCP_ESTABLISHED 1
#define TCP_FIN_WAIT1 4
#define TCP_FIN_WAIT2 5
#define TCP_CLOSE_WAIT 8
#define TCP_CLOSING 11
#define ECONNABORTED 103

/* Whether the peer cannot send any more data in this state. Closing by the app
 * alone does not count, because the response may still have been on its way.
 */
static __always_inline bool all_heard(int was, int now)
{
	if (now != TCP_CLOSE)
		return now == TCP_CLOSE_WAIT;
	return was == TCP_SYN_SENT || was == TCP_ESTABLISHED ||
	       was == TCP_FIN_WAIT1 || was == TCP_FIN_WAIT2 ||
	       was == TCP_CLOSING;
}

/* Connections of the client to a server, and connections of apps to the client.
 */
SEC("tp_btf/inet_sock_set_state")
int server_answers(__u64 *ctx)
{
	struct tcp_sock *sk;
	int was = ctx[1], now = ctx[2], err;

	if (!cfg.client_uid || !all_heard(was, now))
		return 0;
	sk = bpf_skc_to_tcp_sock((void *)ctx[0]);
	if (!sk)
		return 0;
	/* closed by netd because the network has disconnected */
	err = ((struct sock___owned *)sk)->sk_err;
	if (err == ECONNABORTED)
		return 0;
	look_at_server(sk, was, err || now == TCP_CLOSE_WAIT);
	look_at_app(sk, err || now == TCP_CLOSE_WAIT);
	return 0;
}

/* same for connections that are open */
SEC("iter/tcp")
int servers_now(struct bpf_iter__tcp *ctx)
{
	struct sock_common *skc = ctx->sk_common;
	struct tcp_sock *sk = skc ? bpf_skc_to_tcp_sock(skc) : NULL;

	if (sk && cfg.client_uid &&
	    (skc->skc_state == TCP_SYN_SENT ||
	     skc->skc_state == TCP_ESTABLISHED)) {
		look_at_server(sk, skc->skc_state, false);
		look_at_app(sk, false);
	}
	return 0;
}

/* Cookies of all open connections that have been routed. */
SEC("iter/tcp")
int open_now(struct bpf_iter__tcp___seq *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	struct sock_common *skc = ctx->sk_common;
	struct tcp_sock *sk = skc ? bpf_skc_to_tcp_sock(skc) : NULL;
	__u64 cookie;

	if (!sk || skc->skc_state == TCP_CLOSE ||
	    !bpf_sk_storage_get(&choices, sk, NULL, 0))
		return 0;
	cookie = bpf_get_socket_cookie(sk);
	bpf_seq_write(seq, &cookie, sizeof(cookie));
	return 0;
}

/* ---- connections blocked by the system ---- */

#pragma clang attribute push(__attribute__((preserve_access_index)), \
			     apply_to = record)
struct flowi_common___sender {
	__u8 flowic_proto;
	struct {
		__u32 val;
	} flowic_uid;
};

struct flowi_uli___to {
	struct {
		__be16 dport;
	} ports;
};

struct flowi4___lookup {
	struct flowi_common___sender __fl_common;
	__be32 daddr;
	struct flowi_uli___to uli;
};

struct flowi6___lookup {
	struct flowi_common___sender __fl_common;
	struct in6_addr daddr, saddr;
	struct flowi_uli___to uli;
};

struct fib6_table___id {
	__u32 tb6_id;
};

#pragma clang attribute pop

#define RT_TABLE_LOCAL 255

/* Rule because of which the system blocks this UID, or RULE_MAX. This includes
 * UIDs that are not in use yet. Components of the system can stop working if
 * they see no network, so they have to be named by a rule. The system does not
 * block the SDK sandbox.
 */
static __always_inline __u32 blocks(__u32 uid)
{
	__u32 id = uid % PER_USER, rule;

	if (id < FIRST_SYSTEM || id >= FIRST_SANDBOX)
		return RULE_MAX;
	rule = closes(uid, 0);
	if (rule >= RULE_MAX || out_of(rule) != OUT_REJECT ||
	    (id < FIRST_APP && !routes[rule].match))
		return RULE_MAX;
	return rule;
}

struct range_search {
	__u32 start;
	__u32 found; /* 0 or 1. A bool would be returned without a check */
	struct blocked_range range;
};

static long extend_range(__u64 i, void *ctx)
{
	struct range_search *s = ctx;
	__u32 uid = s->start + i;

	if (blocks(uid) >= RULE_MAX)
		return s->found ? 1 : 0;
	if (!s->found)
		s->range.from = uid;
	s->range.to = uid;
	s->found = 1;
	return 0;
}

/* Find the first such range in a range of UIDs. Returns whether there is one. */
SEC("syscall")
int blocked_range(struct blocked_range *ctx)
{
	struct range_search s = { .start = ctx->from };

	bpf_loop(ctx->to - ctx->from + 1, extend_range, &s, 0);
	*ctx = s.range;
	return s.found;
}

/* The system blocks an app without network with a routing rule, see
 * no_network.c. As no packet is sent, its attempts are recorded when the kernel
 * looks up the route. The hooks for connections are not available, see above.
 * The first routing rule is always that for local addresses.
 */
static __noinline void note_blocked(const struct flow_key *key, __u32 uid)
{
	struct flow_choice f = { .uid = uid, .out = OUT_REJECT };

	/* The resolver of Android connects UDP sockets to port 0 to find out which
	 * addresses the phone has: have_ipv4_connectivity() in getaddrinfo.cpp.
	 */
	if (!key->dport ||
	    (key->proto != IPPROTO_TCP && key->proto != IPPROTO_UDP))
		return;
	f.rule = blocks(uid);
	if (f.rule < RULE_MAX && !own(&key->daddr))
		note(key, &f);
}

SEC("tp_btf/fib_table_lookup")
int blocked4(__u64 *ctx)
{
	const struct flowi4___lookup *to = (void *)ctx[1];
	struct flow_key key = {};

	if (ctx[0] != RT_TABLE_LOCAL)
		return 0;
	map4(&key.daddr, to->daddr);
	key.dport = to->uli.ports.dport;
	key.proto = to->__fl_common.flowic_proto;
	note_blocked(&key, to->__fl_common.flowic_uid.val);
	return 0;
}

/* If the socket has no address and the lookup fails, the kernel selects one and
 * looks up again, see ip6_dst_lookup_tail(). The first lookup is ignored.
 */
SEC("tp_btf/fib6_table_lookup")
int blocked6(__u64 *ctx)
{
	const struct fib6_table___id *table = (void *)ctx[2];
	const struct flowi6___lookup *to = (void *)ctx[3];
	struct flow_key key = {};
	struct in6_addr at = to->saddr;

	__builtin_memcpy(&key.saddr, &at, sizeof(at));
	if (table->tb6_id != RT_TABLE_LOCAL || is_zero(&key.saddr))
		return 0;
	at = to->daddr;
	__builtin_memcpy(&key.daddr, &at, sizeof(at));
	key.dport = to->uli.ports.dport;
	key.proto = to->__fl_common.flowic_proto;
	note_blocked(&key, to->__fl_common.flowic_uid.val);
	return 0;
}

/* Called for each DNS lookup of all apps, see android/lookups.c. */
SEC("syscall")
int blocked_lookup(struct lookup *ctx)
{
	struct flow_choice f = { .began = since_start() };
	struct lookup lookup;

	f.rule = blocks(ctx->uid);
	/* for an assignment, clang uses twice the size on the stack */
	if (f.rule < RULE_MAX &&
	    !bpf_probe_read_kernel(&lookup, sizeof(lookup), ctx))
		add_refusal(&lookups, &lookup, &f);
	return 0;
}

/* ---- termination by signals ---- */

#pragma clang attribute push(__attribute__((preserve_access_index)), \
			     apply_to = record)
struct task_struct___ending {
	int tgid;
	struct task_struct___ending *real_parent;
	char comm[16];
};

#pragma clang attribute pop

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, ENDING_OF);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u32);
	__type(value, __s32);
} noted_of SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, ENDINGS);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u32);
	__type(value, struct ending);
} endings SEC(".maps");
/* total number of entries */
__u32 nendings;

#define SIGILL 4
#define SIGABRT 6
#define SIGBUS 7
#define SIGKILL 9
#define SIGSEGV 11
#define ENDS                                                           \
	(1u << SIGILL | 1u << SIGABRT | 1u << SIGBUS | 1u << SIGKILL | \
	 1u << SIGSEGV)

/* Android and vendor cleaners kill processes with SIGKILL, and a killed process
 * cannot log the reason. This records the sender of the signal for the log. It
 * cannot be prevented, see service.c.
 */
SEC("tp_btf/signal_generate")
int ended_by(__u64 *ctx)
{
	int sig = ctx[0];
	struct task_struct___ending *task = (void *)ctx[2];
	struct task_struct___ending *by = (void *)bpf_get_current_task_btf();
	__s32 pid, by_pid = bpf_get_current_pid_tgid() >> 32;
	const __s32 *service, *daemon;
	struct ending *e;
	__u32 place;

	if (sig < SIGILL || sig > SIGSEGV || !(ENDS & 1u << sig))
		return 0;
	service = bpf_map_lookup_elem(&noted_of, &(__u32){ ENDING_SERVICE });
	daemon = bpf_map_lookup_elem(&noted_of, &(__u32){ ENDING_DAEMON });
	if (!service || !daemon)
		return 0;
	pid = BPF_CORE_READ(task, tgid);
	if (pid != *service && pid != *daemon &&
	    BPF_CORE_READ(task, real_parent, tgid) != *daemon)
		return 0;
	/* ignore signals from the parent process, which are intentional, and
	 * from init cleaning up after a process that has exited
	 */
	if (sig == SIGKILL &&
	    (by_pid == *service ||
	     by_pid == BPF_CORE_READ(task, real_parent, tgid)))
		return 0;
	place = __sync_fetch_and_add(&nendings, 1) % ENDINGS;
	e = bpf_map_lookup_elem(&endings, &place);
	if (!e)
		return 0;
	e->at = bpf_ktime_get_boot_ns() / 1000000000;
	e->pid = pid;
	e->sig = sig;
	e->by_pid = by_pid;
	e->by_uid = bpf_get_current_uid_gid();
	BPF_CORE_READ_STR_INTO(&e->name, task, comm);
	bpf_get_current_comm(e->by, sizeof(e->by));
	BPF_CORE_READ_STR_INTO(&e->parent, by, real_parent, comm);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
