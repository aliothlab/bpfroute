// SPDX-License-Identifier: GPL-2.0-or-later
/* The datagrams of this host's sockets, and what every packet of theirs has to
 * pass on its way out. Its connections are decided in socket.bpf.c.
 */
#include "kernel.h"
#include "abi.h"
#include "address.h"
#include "config.h"
#include "count.h"
#include "entry.h"
#include "event.h"
#include "exit.h"
#include "flow.h"
#include "identity.h"
#include "maps.h"
#include "packet.h"
#include "policy.h"
#include "report.h"

/* What the kernel takes from a program that decides over what is sent. The last
 * is a packet that is lost on the way, not one that may not go: who sent it is
 * not told.
 */
enum { REFUSED, SENT, LOST };

/* The outbound of a datagram, decided once per flow; OUT_LOST if that cannot be
 * noted.
 */
#define OUT_LOST 0xfd

/* What connect() or sendmsg() decided for this datagram, if that or what the rules
 * say now leaves by an interface of its own: it has the source for the one or the
 * other already. If it is its content that sends it elsewhere, which neither of
 * them could see, it cannot go there and may not go here.
 */
static __noinline void as_asked(const struct sock_info *info __arg_nonnull,
				const struct pkt *p __arg_nonnull,
				struct flow *nf __arg_nonnull)
{
	struct held held = info->held;
	struct endpoint to = {
		.ip = p->key.daddr,
		.port = p->key.dport,
	};
	struct flow_key any;
	struct flow *asked;

	from_any(&any, &p->key);
	asked = flow_lookup(&host_flows, &any);
	if (asked && asked->kind == FLOW_ASKED &&
	    asked->noted.source == nf->noted.source) {
		held.out = asked->out;
		held.rule = asked->rule;
	} else if (!held.there || !same_addr(&held.to, &to) ||
		   !flow_valid(held.out, held.gen)) {
		return;
	}
	if (!exit_of(held.out) && !exit_of(nf->out))
		return;
	if (nf->rule < RULE_MAX && routes[nf->rule].match & cfg.stun_bits) {
		nf->out = OUT_REJECT;
		return;
	}
	nf->out = held.out;
	nf->rule = held.rule;
}

static __always_inline __u8 datagram_out(struct __sk_buff *skb,
					 struct sock_info *info,
					 const struct pkt *p,
					 struct flow *entry, __u32 now)
{
	__u64 cookie = bpf_get_socket_cookie(skb), bits;
	struct flow nf = { .rule = RULE_MAX };
	struct flow_event *event;
	int noted;

	if (entry && entry->kind == FLOW_DECIDED &&
	    entry->noted.source == cookie && !flow_idle(entry, now) &&
	    flow_valid(entry->out, entry->gen)) {
		noted_change(&entry->noted, now, 0);
		return entry->out;
	}
	bits = identity_bits(info);
	if (info->forced) {
		nf.out = info->forced - 1;
	} else {
		nf.rule = rule_of(bits | content_bits(skb, p) |
				  dst_bits(&p->key.daddr, p->key.dport,
					   IPPROTO_UDP, info->process,
					   asking_program(info)));
		nf.out = out_of(nf.rule);
	}
	nf.noted.source = cookie;
	if (cfg.exits)
		as_asked(info, p, &nf);
	nf.gen = gen_of(nf.out);
	noted = flow_write(&host_flows, &p->key, &nf, now, entry);
	if (noted == FLOW_LOST)
		return OUT_LOST;
	event = noted == FLOW_BEGUN ? event_reserve(EVENT_HOST) : NULL;
	if (event) {
		event_set_sock(event, info, bits);
		event->cookie = cookie;
		event->key = p->key;
		event->rule = nf.rule;
		event->out = nf.out;
		event_submit(event);
	}
	return nf.out;
}

/* What a proxy answers in the name of a remote address is for this host and for
 * LAN hosts. When the one who asked has gone, the route may lead outside.
 */
static __always_inline bool answer_astray(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex;

	return is_proxy(bpf_get_socket_uid(skb)) &&
	       !bpf_map_lookup_elem(&by_iif, &ifindex);
}

/* a packet's addresses and ports as the lookup of sockets takes them */
static __always_inline __u32 tuple_of(struct bpf_sock_tuple *t,
				      const struct flow_key *key, bool v6)
{
	if (v6) {
		__builtin_memcpy(t->ipv6.saddr, &key->saddr, 16);
		__builtin_memcpy(t->ipv6.daddr, &key->daddr, 16);
		t->ipv6.sport = key->sport;
		t->ipv6.dport = key->dport;
		return sizeof(t->ipv6);
	}
	t->ipv4.saddr = key->saddr.a[3];
	t->ipv4.daddr = key->daddr.a[3];
	t->ipv4.sport = key->sport;
	t->ipv4.dport = key->dport;
	return sizeof(t->ipv4);
}

/* Whether what a proxy answers finds somebody here: else the kernel would say so
 * to the remote address, from this host's own.
 */
static __noinline bool awaited(struct __sk_buff *skb, const struct pkt *p,
			       __u32 now)
{
	struct bpf_sock_tuple t = {};
	struct flow *entry;
	struct flow_key key;
	struct bpf_sock *sk;
	__u32 len;

	flow_reverse(&key, &p->key);
	entry = flow_find(&host_flows, &key);
	if (entry) {
		noted_change(&entry->noted, now, 0);
		return true;
	}
	len = tuple_of(&t, &p->key, p->v6);
	sk = bpf_sk_lookup_udp(skb, &t, len, BPF_F_CURRENT_NETNS, 0);
	if (sk)
		bpf_sk_release(sk);
	return sk;
}

/* An error of this host's about a packet from a proxy goes to the address that
 * the proxy spoke for, not by way of the proxy, and quotes what it said.
 */
static __noinline bool tells_of_proxy(struct __sk_buff *skb)
{
	struct bpf_sock_tuple t = {};
	struct pkt p = {}, about = {};
	struct flow *entry;
	struct flow_key key;
	struct bpf_sock *sk;
	bool ours;
	__u32 len;

	if (bpf_get_netns_cookie(skb) != cfg.netns ||
	    parse(skb, 0, &p) != PKT_OTHER || !icmp_error(skb, &p, &about))
		return false;
	flow_reverse(&key, &about.key);
	if (key.proto == IPPROTO_UDP) {
		if (flow_find(&host_flows, &about.key))
			return true;
		entry = flow_find(&host_flows, &key);
		return entry && proxy(entry->out);
	}
	if (key.proto != IPPROTO_TCP)
		return false;
	len = tuple_of(&t, &key, p.v6);
	sk = bpf_skc_lookup_tcp(skb, &t, len, BPF_F_CURRENT_NETNS, 0);
	if (!sk)
		return false;
	ours = sk->state != TCP_LISTEN;
	bpf_sk_release(sk);
	return ours;
}

/* connect() was judged by where it said it goes; a source route goes elsewhere
 * first.
 */
static __always_inline bool goes_to_peer(struct __sk_buff *skb,
					 struct bpf_sock *sk)
{
	struct ip to, peer;
	struct ipv6hdr ip6;
	struct iphdr ip;

	ctx_load_ip6(peer.a, sk->dst_ip6);
	if (skb_protocol(skb) == bpf_htons(ETH_P_IP)) {
		if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)))
			return false;
		map4(&to, ip.daddr);
		map4(&peer, (__force __be32)sk->dst_ip4);
	} else {
		if (bpf_skb_load_bytes(skb, 0, &ip6, sizeof(ip6)))
			return false;
		copy6(&to, ip6.daddr.s6_addr32);
	}
	return same_ip(&to, &peer);
}

/* A query on its way to the relay is noted before the relay has it. */
static __always_inline int
query_egress(struct __sk_buff *skb, const struct pkt *p, struct sock_info *info)
{
	struct asker asker = {
		.bits = identity_bits(info),
		.who = info->process,
		.info = info,
	};

	return note_query(skb, p, &p->key.daddr, &asker) ? SENT : LOST;
}

static __always_inline int datagram_egress(struct __sk_buff *skb,
					   const struct pkt *p,
					   struct sock_info *info)
{
	__u32 ifindex = skb->ifindex, now = seconds();
	bool inside = ifindex == LOOPBACK_IFINDEX;
	struct flow *entry;
	__u8 out;

	if (inside && info->remote)
		return awaited(skb, p, now) ? SENT : REFUSED;
	entry = flow_find(&host_flows, &p->key);
	if (entry && entry->kind == FLOW_INBOUND && !flow_idle(entry, now)) {
		noted_change(&entry->noted, now, 0);
		return SENT;
	}
	/* a flow is noted only for what leaves this host */
	if ((inside || !entry) && addr_is_local(&p->key.daddr))
		return SENT;
	out = datagram_out(skb, info, p, entry, now);
	if (out == OUT_LOST)
		return LOST;
	if (exit_of(out))
		return leaves_by_exit(out, ifindex) ? SENT : REFUSED;
	if (!proxy(out))
		return out == OUT_REJECT ? REFUSED : SENT;
	if (!bpf_map_lookup_elem(&uplinks, &ifindex)) {
		count(STAT_NO_RULE);
		return REFUSED;
	}
	skb->mark = cfg.mark_tproxy;
	return SENT;
}

/* Whether a connection was to leave by the interface of an outbound that it
 * does not leave by, or that is gone.
 */
static __always_inline bool off_its_exit(const struct sock_info *info,
					 __u32 ifindex)
{
	return info->held.there &&
	       (!flow_valid(info->held.out, info->held.gen) ||
		!leaves_by_exit(info->held.out, ifindex));
}

SEC("cgroup_skb/egress")
int host_egress(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex;
	bool tcp, inside = ifindex == LOOPBACK_IFINDEX;
	struct bpf_sock *sk = skb->sk;
	struct sock_info *info;
	struct endpoint to = {};
	struct pkt p;

	if (!sk)
		return SENT;
	sk = bpf_sk_fullsock(sk);
	if (!sk)
		return SENT;
	if (sk->protocol == IPPROTO_ICMP || sk->protocol == IPPROTO_ICMPV6)
		return !inside && tells_of_proxy(skb) ? REFUSED : SENT;
	tcp = sk->protocol == IPPROTO_TCP;
	if (!tcp && sk->protocol != IPPROTO_UDP)
		return SENT;
	if (tcp && inside && sk->state != BPF_TCP_SYN_SENT)
		return SENT;
	info = bpf_sk_storage_get(&sock_info, sk, NULL, 0);
	if (!inside && info && info->remote && answer_astray(skb)) {
		count(STAT_RP_FILTER);
		return REFUSED;
	}
	if (tcp && !inside && info && off_its_exit(info, ifindex))
		return REFUSED;
	if (tcp && sk->state != BPF_TCP_SYN_SENT)
		return SENT;
	/* a connection begun while nothing decided connections stays in */
	if (tcp && (!info || !info->connecting))
		return REFUSED;
	if (!info || info->kind == SOCK_NETNS_OTHER)
		return SENT;
	if (tcp && !inside)
		return !info->hijacked && goes_to_peer(skb, sk) ? SENT :
								  REFUSED;
	if (parse(skb, 0, &p) != PKT_WHOLE) {
		count(STAT_MALFORMED);
		return REFUSED;
	}
	to.ip = p.key.daddr;
	to.port = p.key.dport;
	if (info->hijacked && same_addr(&to, &info->relay))
		return inside && to.port == bpf_htons(cfg.relay_port) ?
			       query_egress(skb, &p, info) :
			       REFUSED;
	if (inside && cfg.relay_port && to.port == bpf_htons(cfg.relay_port))
		return REFUSED;
	return tcp ? SENT : datagram_egress(skb, &p, info);
}

/* sendmsg() does not know yet which address it answers from. If the peer came by
 * the interface of an outbound, that is not the one the table main would take.
 */
static __noinline void note_peer(struct __sk_buff *skb,
				 const struct flow_key *key __arg_nonnull,
				 __u32 now)
{
	__u32 ifindex = skb->ifindex;
	__u8 *out = bpf_map_lookup_elem(&exit_links, &ifindex);
	struct flow nf = { .kind = FLOW_INBOUND, .out = OUT_LOCAL }, *there;
	struct flow_key any;

	if (out && bpf_map_lookup_elem(&local_addrs, &key->saddr)) {
		nf.to.ip = key->saddr;
		nf.out = *out;
	}
	nf.gen = gen_of(nf.out);
	nf.noted.source = bpf_get_socket_cookie(skb);
	from_any(&any, key);
	there = flow_find(&host_flows, &any);
	if (there && !flow_idle(there, now) &&
	    flow_valid(there->out, there->gen) &&
	    (there->kind != FLOW_INBOUND ||
	     same_ip(&there->to.ip, &nf.to.ip))) {
		noted_change(&there->noted, now, 0);
		return;
	}
	flow_write(&host_flows, &any, &nf, now, there);
}

static __always_inline void
tell_inbound(struct __sk_buff *skb, const struct pkt *p, struct sock_info *info)
{
	struct flow_event *event;

	if (p->key.dport == bpf_htons(cfg.relay_port) ||
	    !bpf_map_lookup_elem(&local_addrs, &p->key.daddr))
		return;
	event = event_reserve(EVENT_INBOUND);
	if (!event)
		return;
	event_set_sock(event, info, identity_bits(info));
	event->cookie = bpf_get_socket_cookie(skb);
	event->key = p->key;
	event_set_interface(event, skb->ifindex);
	event_submit(event);
}

/* What somebody else started must be answered the way it came in. A flow this
 * host started stays as decided whatever comes in for it, until it has been
 * silent for long enough to count as over.
 */
SEC("cgroup_skb/ingress")
int host_ingress(struct __sk_buff *skb)
{
	struct bpf_sock *sk = skb->sk;
	struct flow nf = {}, *entry;
	struct sock_info *info;
	__u32 now = seconds();
	struct flow_key key;
	struct pkt p;
	int noted;

	if (!sk || skb->ifindex == LOOPBACK_IFINDEX)
		return 1;
	sk = bpf_sk_fullsock(sk);
	if (!sk || sk->protocol != IPPROTO_UDP)
		return 1;
	info = bpf_sk_storage_get(&sock_info, sk, NULL, 0);
	if (!info)
		return 1;
	if (info->kind == SOCK_NETNS_OTHER)
		return 1;
	if (parse(skb, 0, &p) != PKT_WHOLE || p.key.proto != IPPROTO_UDP)
		return 1;
	flow_reverse(&key, &p.key);
	entry = flow_find(&host_flows, &key);
	if (entry && entry->kind == FLOW_INBOUND && !flow_idle(entry, now)) {
		noted_change(&entry->noted, now, 0);
	} else if (!entry || flow_idle(entry, now)) {
		nf.kind = FLOW_INBOUND;
		nf.out = OUT_LOCAL;
		nf.noted.source = bpf_get_socket_cookie(skb);
		noted = flow_write(&host_flows, &key, &nf, now, entry);
		if (noted == FLOW_LOST)
			return 0;
		if (noted == FLOW_BEGUN)
			tell_inbound(skb, &p, info);
	} else {
		return 1;
	}
	if (cfg.exits)
		note_peer(skb, &key, now);
	return 1;
}

/* The outbound whose interface has the source of a packet of this host. */
static __always_inline __u8 *exit_of_source(struct __sk_buff *skb)
{
	struct ip from;
	__be32 v4;

	if (skb_protocol(skb) == bpf_htons(ETH_P_IP)) {
		if (bpf_skb_load_bytes_relative(
			    skb, offsetof(struct iphdr, saddr), &v4, sizeof(v4),
			    BPF_HDR_START_NET))
			return NULL;
		map4(&from, v4);
	} else if (skb_protocol(skb) != bpf_htons(ETH_P_IPV6) ||
		   bpf_skb_load_bytes_relative(
			   skb, offsetof(struct ipv6hdr, saddr), &from,
			   sizeof(from), BPF_HDR_START_NET)) {
		return NULL;
	}
	return bpf_map_lookup_elem(&exit_addrs, &from);
}

/* Whether an interface that outbounds have for themselves lets the packet go
 * here. What a tunnel has put a LAN host's into comes from nowhere. This host's
 * own were held against it in host_egress, but what the kernel says by itself
 * belongs to no socket: that a connection is no more. To a LAN that may come
 * from any address.
 *
 * The first interface that a packet leaves by is that of its route. A bridge, a
 * bond or a VLAN passes it on to the one below, which is not asked again:
 * tc_index stays with the packet until a tunnel makes another one of it.
 */
static __noinline bool may_leave(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex, mark = skb->mark;
	bool own = !skb->ingress_ifindex;
	__u8 *out;

	if (skb->tc_index == LEAVES_RIGHT)
		return true;
	out = own ? exit_of_source(skb) :
		    bpf_map_lookup_elem(&exit_marks, &mark);
	if (!out)
		return true;
	if (!(own && bpf_map_lookup_elem(&by_iif, &ifindex)) &&
	    !leaves_by_exit(*out, ifindex))
		return false;
	skb->tc_index = LEAVES_RIGHT;
	return true;
}

/* What is meant for a proxy turns back into this host, where the routing rule
 * takes it to the proxy's socket.
 */
SEC("tcx/egress")
int uplink_egress(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex, *framing;
	struct ethhdr eth = {};

	if (cfg.exits && !may_leave(skb))
		return TCX_DROP;
	if (!cfg.mark_tproxy || skb->mark != cfg.mark_tproxy)
		return TCX_NEXT;
	/* a LAN host's packet with this mark and on its way out: the routing
	 * rule is gone
	 */
	framing = bpf_map_lookup_elem(&uplinks, &ifindex);
	if (skb->ingress_ifindex || !framing) {
		count(STAT_NO_RULE);
		return TCX_DROP;
	}
	if (*framing == UPLINK_IP && bpf_skb_change_head(skb, ETH_HLEN, 0))
		return TCX_DROP;
	eth.h_proto = skb_protocol(skb);
	if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0))
		return TCX_DROP;
	return bpf_redirect(LOOPBACK_IFINDEX, BPF_F_INGRESS);
}

char LICENSE[] SEC("license") = "GPL";
