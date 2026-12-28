// SPDX-License-Identifier: GPL-2.0-or-later
/* What the sockets of an Android phone send, judged where it leaves by an
 * interface to the network. Every hook of a cgroup is netd's alone there, and it
 * is netd that a query for a name comes from: only the packet says whose it is.
 *
 * What goes to a proxy, or to the relay of the daemon, turns back into this
 * device by lo. A rule for its mark keeps it there, and its socket is found by
 * what was decided. Without the rule, without the socket or without the daemon it
 * goes nowhere.
 */
#include "older.h"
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

/* in tc_index: a packet that was judged. One to an IPv4 address leaves a network
 * of IPv6 by two interfaces, the first makes it a packet of IPv6.
 */
#define JUDGED 0xb2f1

struct uid_range ranges[RANGES_MAX];
__u32 nranges;

/* Every connection that was there before has been looked at: one that nothing is
 * known of began elsewhere.
 */
__u32 settled;
/* the ports that somebody listens on, while the connections are looked at */
__u64 listening[1024];
/* how many sockets of the client were found the last time */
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

/* The apps of every user, by their number without the user's. Those of one user are
 * in by_uid.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, APPS_MAX);
	__type(key, __u32);
	__type(value, __u64);
} apps SEC(".maps");

/* the apps that settle_apps() looks at, see CHANGED_ALL() */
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

extern int bpf_sock_destroy(struct sock_common *sock) __ksym;

/* ---- who, and where to ---- */

static __always_inline __u32 app_of(__u32 uid)
{
	__u32 id = uid % PER_USER;

	return id >= FIRST_SANDBOX && id <= LAST_SANDBOX ? uid - SANDBOX : uid;
}

static __noinline __u64 uid_bits(__u32 uid)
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

static __always_inline bool by_client(__u32 uid)
{
	return cfg.client_uid && uid == cfg.client_uid;
}

/* whether it stays in this device */
static __always_inline bool stays(__u8 out)
{
	return out == OUT_RELAY || proxy(out);
}

static __always_inline __u8 way_of(__u8 out)
{
	return out == OUT_REJECT || stays(out) ? CHOICE_TURNS : CHOICE_LEAVES;
}

/* The rule for a flow, RULE_MAX if it is a query that is taken over. content: the
 * conditions on what it begins with that hold.
 */
static __noinline __u32 judge(const struct flow_key *key, __u32 uid,
			      __u64 content, __u8 *out)
{
	static const struct program none;
	__u64 matched =
		uid_bits(uid) | content |
		dst_bits(&key->daddr, key->dport, key->proto, WHO(uid), &none);
	__u32 rule;

	if (hijacks(matched)) {
		*out = OUT_RELAY;
		return RULE_MAX;
	}
	rule = rule_of(matched);
	*out = out_of(rule);
	return rule;
}

static __always_inline bool note(struct __sk_buff *skb,
				 const struct flow_key *key, __u32 uid,
				 __u32 rule, __u8 out)
{
	struct flow_choice f = {
		.cookie = bpf_get_socket_cookie(skb),
		.config = cfg.id,
		.uid = uid,
		.seen = seconds(),
		.rule = rule,
		.out = out,
	};

	if (!bpf_map_update_elem(&flows, key, &f, BPF_ANY))
		return true;
	count(STAT_INSERT_FAILED);
	return false;
}

/* ---- what becomes of a packet ---- */

/* Puts it behind an Ethernet header, as lo has them. */
static __noinline bool frame(struct __sk_buff *skb, struct pkt *p)
{
	struct ethhdr eth = { .h_proto = skb->protocol };

	if (!p->l3) {
		if (bpf_skb_change_head(skb, ETH_HLEN, 0))
			return false;
		p->l3 += ETH_HLEN;
		p->l4 += ETH_HLEN;
	}
	return !bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0);
}

/* A link-local address is one of its link, so there it comes back from. */
static __noinline int turn_back_there(struct __sk_buff *skb)
{
	struct ethhdr eth;

	if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)))
		return TCX_DROP;
	__builtin_memcpy(eth.h_dest, eth.h_source, ETH_ALEN);
	if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0))
		return TCX_DROP;
	skb->mark |= MARK;
	return bpf_redirect(skb->ifindex, BPF_F_INGRESS);
}

static __always_inline int turn_back(struct __sk_buff *skb, struct pkt *p)
{
	if (link_local(&p->key.daddr))
		return turn_back_there(skb);
	if (!frame(skb, p))
		return TCX_DROP;
	skb->mark |= MARK;
	return bpf_redirect(LOOPBACK_IFINDEX, BPF_F_INGRESS);
}

/* The app hears at once that its packet goes nowhere, in the name of where it was
 * sent.
 */
static __noinline int refuse(struct __sk_buff *skb, struct pkt *p, int kind)
{
	struct ip own = p->key.daddr;

	if (!answerable(skb, p) || !frame(skb, p) ||
	    !(resets(p, kind) ? reset(skb, p) :
				port_unreachable(skb, p, &own, false)))
		return TCX_DROP;
	return bpf_redirect(LOOPBACK_IFINDEX, BPF_F_INGRESS);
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

/* The others of a packet come after the first one and go where it went. */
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
	if (out == OUT_REJECT)
		return refuse(skb, p, kind);
	return stays(out) ? turn_back(skb, p) : pass(skb);
}

/* Who asks, before the relay has the query itself. */
static __noinline bool note_asker(struct __sk_buff *skb, const struct pkt *p,
				  __u32 uid)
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
		.src.bits = uid_bits(uid),
		.mark = skb->mark,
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

/* A packet that no app has sent, as an app has closed: whether the other end of
 * the connection is a socket in this device.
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

static __noinline int connects(struct __sk_buff *skb, struct pkt *p,
			       struct bpf_sock *sk, __u32 uid)
{
	struct choice c = { .config = cfg.id }, *there = NULL;
	__u32 rule = RULE_MAX;
	__u8 out;

	if (sk)
		there = bpf_sk_storage_get(&choices, sk, NULL, 0);
	if (there && there->forced) {
		c.forced = there->forced;
		out = c.forced - 1;
	} else {
		rule = judge(&p->key, uid, 0, &out);
	}
	c.way = way_of(out);
	c.out = out;
	if (out == OUT_RELAY && !note_asker(skb, p, uid)) {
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
	if (!note(skb, &p->key, uid, rule, out))
		return TCX_DROP;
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
		return pass(skb);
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

/* ---- UDP ---- */

static __noinline int udp(struct __sk_buff *skb, struct pkt *p, int kind,
			  __u32 uid)
{
	__u64 cookie = bpf_get_socket_cookie(skb);
	struct bpf_sock *sk = skb->sk;
	struct flow_choice *f;
	__u32 now = seconds(), rule = RULE_MAX;
	struct choice *c;
	__u8 out;

	if (sk)
		sk = bpf_sk_fullsock(sk);
	/* what a tunnel of the kernel has made of a packet still has the socket
	 * that the packet inside is from
	 */
	if (!sk || sk->protocol != IPPROTO_UDP ||
	    sk->src_port != bpf_ntohs(p->key.sport))
		return send(skb, p, kind, OUT_LOCAL);
	f = bpf_map_lookup_elem(&flows, &p->key);
	if (f && f->cookie == cookie && f->config == cfg.id && f->uid == uid &&
	    now - f->seen <= UDP_IDLE) {
		out = f->out;
		if (f->seen != now)
			f->seen = now;
	} else {
		c = bpf_sk_storage_get(&choices, sk, NULL, 0);
		if (c && c->forced)
			out = c->forced - 1;
		else
			rule = judge(&p->key, uid, content_bits(skb, p), &out);
		if (!note(skb, &p->key, uid, rule, out))
			return TCX_DROP;
	}
	if (out == OUT_RELAY && !note_asker(skb, p, uid)) {
		count(STAT_QUERY_DROPPED);
		return TCX_DROP;
	}
	return send(skb, p, kind, out);
}

/* ---- the interfaces to the network ---- */

/* An error of this device's about what a proxy has said goes to the address that
 * the proxy spoke for, and quotes it.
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

/* The resolver of a home network often is the link-local address of the router. Of all
 * that goes to such an address only a query that is taken over is judged. A mobile
 * network has none: there is no router on its link.
 */
static __noinline bool asks_router(const struct flow_key *key, __u32 uid)
{
	static const struct program none;

	return key->dport == bpf_htons(53) && link_local(&key->daddr) &&
	       hijacks(uid_bits(uid) | dst_bits(&key->daddr, key->dport,
						key->proto, WHO(uid), &none));
}

static __always_inline int egress(struct __sk_buff *skb, __u32 l3)
{
	__u32 uid;
	struct pkt p;
	int kind;

	/* what comes from another device is not judged, neither is what already was */
	if (skb->ingress_ifindex || skb->tc_index == JUDGED)
		return TCX_NEXT;
	kind = parse(skb, l3, &p);
	if (kind == PKT_BAD) {
		count(STAT_MALFORMED);
		return TCX_DROP;
	}
	if (kind == PKT_OTHER)
		return tells_of_proxy(skb, &p) ? TCX_DROP : TCX_NEXT;
	uid = app_of(bpf_get_socket_uid(skb));
	/* It speaks to its server from here, and to an app in the name of others: if
	 * the app's address has gone, that finds its way out.
	 */
	if (by_client(uid))
		return bpf_map_lookup_elem(&local_addrs, &p.key.saddr) ?
			       pass(skb) :
			       TCX_DROP;
	if (addr_is_local(&p.key.daddr) &&
	    (kind == PKT_REST || !l3 || !asks_router(&p.key, uid)))
		return pass(skb);
	if (kind == PKT_REST)
		return fragment(skb, &p);
	if (p.key.proto == IPPROTO_TCP)
		return tcp(skb, &p, uid);
	return udp(skb, &p, kind, uid);
}

/* Wi-Fi: the packet stands behind an Ethernet header. */
SEC("tcx/egress")
int uplink_ether(struct __sk_buff *skb)
{
	return egress(skb, ETH_HLEN);
}

/* a mobile network: it does not */
SEC("tcx/egress")
int uplink_ip(struct __sk_buff *skb)
{
	return egress(skb, 0);
}

/* ---- the sockets that take what stays here ---- */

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
	/* see turn_back_there() */
	there = link_local(&key.daddr);
	if (there ? ctx->ingress_ifindex == LOOPBACK_IFINDEX :
		    ctx->ingress_ifindex != LOOPBACK_IFINDEX ||
			    addr_is_local(&key.daddr))
		return SK_PASS;
	key.sport = ctx->remote_port;
	key.dport = bpf_htons(port);
	key.proto = ctx->protocol;
	f = bpf_map_lookup_elem(&flows, &key);
	if (there && (!f || f->out != OUT_RELAY))
		return SK_PASS;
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

/* What the client listens on: nothing else can be put into the table by the
 * daemon, which does not have the client's sockets.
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

/* ---- the connections that were there before ---- */

#pragma clang attribute push(__attribute__((preserve_access_index)), \
			     apply_to = record)
struct sock_common___other_end {
	__be32 skc_daddr;
	__be16 skc_dport;
	struct in6_addr skc_v6_daddr;
};
#pragma clang attribute pop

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

/* Those that listen come first. A connection to a port of theirs was begun by the
 * other end. One of this device's that is not to leave as it is, or that did not
 * by the configuration before, ends here: its app connects again.
 */
SEC("iter/tcp")
int settle(struct bpf_iter__tcp *ctx)
{
	struct choice now = { .config = cfg.id }, *was;
	struct sock_common *skc = ctx->sk_common;
	__u32 uid = app_of(ctx->uid), ifindex;
	struct tcp_sock *sk;
	struct flow_key key;
	__u16 port;
	__u8 out;

	if (!skc || (skc->skc_family != AF_INET && skc->skc_family != AF_INET6))
		return 0;
	port = skc->skc_num;
	if (skc->skc_state == TCP_LISTEN) {
		__sync_fetch_and_or(&listening[port >> 6], 1ull << (port & 63));
		return 0;
	}
	if (skc->skc_state == TCP_TIME_WAIT || skc->skc_state == TCP_CLOSE ||
	    skc->skc_state == TCP_NEW_SYN_RECV || by_client(uid))
		return 0;
	sk = bpf_skc_to_tcp_sock(skc);
	if (!sk)
		return 0;
	was = bpf_sk_storage_get(&choices, sk, NULL, 0);
	if (was && (was->config == cfg.id || was->way == CHOICE_INBOUND))
		return 0;
	/* until it is answered, where it leaves is not to be seen */
	ifindex = sk->inet_conn.icsk_inet.sk.sk_rx_dst_ifindex;
	if (!was && skc->skc_state != TCP_SYN_SENT &&
	    !bpf_map_lookup_elem(&uplinks, &ifindex))
		return 0;
	other_end(&key, skc);
	if (addr_is_local(&key.daddr))
		return 0;
	if (!was && listening[port >> 6] & 1ull << (port & 63)) {
		now.way = CHOICE_INBOUND;
	} else {
		judge(&key, uid, 0, &out);
		now.way = way_of(out);
		now.out = out;
	}
	if (now.way == CHOICE_TURNS || (was && was->way == CHOICE_TURNS))
		bpf_sock_destroy(skc);
	else if (was)
		*was = now;
	else
		bpf_sk_storage_get(&choices, sk, &now,
				   BPF_SK_STORAGE_GET_F_CREATE);
	return 0;
}

/* The rules are the same, but some apps meet other conditions than before. Only what
 * is theirs is looked at, and of it only that ends which would leave otherwise now:
 * the client is the same, so what goes by it can go on.
 */
SEC("iter/tcp")
int settle_apps(struct bpf_iter__tcp *ctx)
{
	struct sock_common *skc = ctx->sk_common;
	__u32 uid = app_of(ctx->uid), all, one = CHANGED_ONE(uid);
	struct flow_key key;
	struct tcp_sock *sk;
	struct choice *was;
	__u8 out;

	all = CHANGED_ALL(uid % PER_USER);
	if (!skc || (!bpf_map_lookup_elem(&changed, &all) &&
		     !bpf_map_lookup_elem(&changed, &one)))
		return 0;
	sk = bpf_skc_to_tcp_sock(skc);
	if (!sk)
		return 0;
	was = bpf_sk_storage_get(&choices, sk, NULL, 0);
	if (!was || was->way == CHOICE_INBOUND || was->forced ||
	    was->out == OUT_RELAY)
		return 0;
	other_end(&key, skc);
	judge(&key, uid, 0, &out);
	if (out != was->out)
		bpf_sock_destroy(skc);
	return 0;
}

/* When nothing is judged any more: what a proxy has answered would go on to the
 * real server.
 */
SEC("iter/tcp")
int end_proxied(struct bpf_iter__tcp *ctx)
{
	struct sock_common *skc = ctx->sk_common;
	struct tcp_sock *sk = skc ? bpf_skc_to_tcp_sock(skc) : NULL;
	struct choice *was;

	if (!sk)
		return 0;
	was = bpf_sk_storage_get(&choices, sk, NULL, 0);
	if (was && was->way == CHOICE_TURNS)
		bpf_sock_destroy(skc);
	return 0;
}

/* ---- who ends this program ---- */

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
/* how many there were */
__u32 nendings;

#define SIGILL 4
#define SIGABRT 6
#define SIGBUS 7
#define SIGKILL 9
#define SIGSEGV 11
#define ENDS                                                           \
	(1u << SIGILL | 1u << SIGABRT | 1u << SIGBUS | 1u << SIGKILL | \
	 1u << SIGSEGV)

/* Android ends what it does not know without a word, and what ended cannot say who
 * it was. This is only told, nothing can be done about it here: see service.c.
 */
SEC("tp_btf/signal_generate")
int ended_by(__u64 *ctx)
{
	int sig = ctx[0];
	struct task_struct___ending *task = (void *)ctx[2];
	struct task_struct___ending *by = (void *)bpf_get_current_task();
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
	/* Who has started a process ends it when that is to do something else, and
	 * init what may be left of one that has ended.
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
