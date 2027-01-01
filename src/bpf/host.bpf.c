// SPDX-License-Identifier: GPL-2.0-or-later
/* UDP decisions and egress checks for this host. TCP connections are decided in
 * socket.bpf.c.
 */
#include "kernel.h"
#include "abi.h"
#include "address.h"
#include "announce.h"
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

/* Return values of cgroup_skb/egress. LOST drops the packet as congestion,
 * without reporting an error to the sender.
 */
enum { REFUSED, SENT, LOST };

/* returned as outbound if a new flow cannot be recorded */
#define OUT_LOST 0xfd

/* Use the decision of connect() or sendmsg() if either it or the current result
 * has its own interface, because the source address has already been chosen for
 * it. If the content of the datagram selects another outbound, which connect()
 * and sendmsg() cannot see, the datagram is refused.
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

/* a datagram of this host and its context. here: it is sent to an address of this
 * host.
 */
struct departure {
	const struct pkt *p;
	struct sock_info *info;
	__u64 cookie;
	__u64 bits;
	__u32 now;
	bool here;
};

/* Decide a new flow. */
static __always_inline void decide(struct __sk_buff *skb,
				   const struct departure *d, struct flow *nf)
{
	const struct sock_info *info = d->info;
	__u64 matched = d->bits | dst_bits(&d->p->key.daddr, d->p->key.dport,
					   IPPROTO_UDP, info->process,
					   asking_program(info));

	if (!info->forced && hijacks(matched)) {
		nf->out = OUT_RELAY;
	} else if (d->here) {
		nf->out =
			info->device && !may_visit(&d->p->key.daddr, matched) ?
				OUT_REJECT :
				OUT_LOCAL;
	} else if (info->forced) {
		nf->out = info->forced - 1;
	} else {
		nf->rule = rule_of(matched | content_bits(skb, d->p));
		nf->out = out_of(nf->rule);
	}
	if (cfg.exits && !d->here)
		as_asked(info, d->p, nf);
}

static __always_inline bool
number_query(struct __sk_buff *skb, const struct departure *d, struct flow *nf)
{
	struct bpf_sock *sk = skb->sk;
	struct asker asker = {
		.bits = d->bits,
		.who = d->info->process,
		.info = d->info,
	};

	sk = sk ? bpf_sk_fullsock(sk) : NULL;
	asker.bound = sk ? sk->bound_dev_if : 0;
	return flow_number(nf, &asker);
}

static __always_inline void tell_host_flow(const struct departure *d,
					   const struct flow *nf)
{
	struct flow_event *event = event_reserve(EVENT_HOST);

	if (!event)
		return;
	event_set_sock(event, d->info, d->bits);
	event->cookie = d->cookie;
	event->key = d->p->key;
	event->rule = nf->rule;
	event->out = nf->out;
	event_submit(event);
}

static __always_inline __u8 datagram_out(struct __sk_buff *skb,
					 struct departure *d,
					 struct flow *entry)
{
	struct flow nf = { .rule = RULE_MAX };
	int noted;

	d->cookie = bpf_get_socket_cookie(skb);
	if (entry && entry->kind == FLOW_DECIDED && !flow_idle(entry, d->now) &&
	    flow_stands(entry, d->cookie, d->now)) {
		noted_change(&entry->noted, d->now, 0);
		return entry->out;
	}
	d->bits = identity_bits(d->info);
	nf.noted.source = d->cookie;
	decide(skb, d, &nf);
	nf.gen = gen_of(nf.out);
	if (nf.out == OUT_RELAY && !number_query(skb, d, &nf))
		return OUT_LOST;
	noted = flow_write(&host_flows, &d->p->key, &nf, d->now, entry);
	if (noted == FLOW_LOST)
		return nf.out == OUT_LOCAL ? OUT_LOCAL : OUT_LOST;
	if (noted == FLOW_BEGUN && nf.out != OUT_RELAY && !d->here)
		tell_host_flow(d, &nf);
	return nf.out;
}

/* Replies of a proxy or the relay are only meant for this host and LAN hosts. If
 * the recipient no longer exists, the route may lead to an uplink.
 */
static __always_inline bool answer_astray(struct __sk_buff *skb,
					  const struct sock_info *info)
{
	__u32 ifindex = skb->ifindex;

	return info->remote &&
	       (info->relay || is_proxy(bpf_get_socket_uid(skb))) &&
	       !bpf_map_lookup_elem(&by_iif, &ifindex);
}

/* bpf_sock_tuple for a flow key */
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

/* Whether there is a recipient for a reply of a proxy. Otherwise the kernel
 * would send an ICMP error to the remote address directly.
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

/* ICMP errors for packets of a proxy would be sent directly to the remote
 * address, revealing this host and part of the content.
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
		return entry && ends_here(entry->out);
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

/* connect() was decided by the destination address, which a source route
 * bypasses.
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

static __always_inline int datagram_egress(struct __sk_buff *skb,
					   const struct pkt *p,
					   struct sock_info *info)
{
	struct departure d = { .p = p, .info = info, .now = seconds() };
	__u32 ifindex = skb->ifindex;
	bool inside = ifindex == LOOPBACK_IFINDEX;
	struct flow *entry;
	__u8 out;

	if (inside && info->remote)
		return awaited(skb, p, d.now) ? SENT : REFUSED;
	entry = flow_find(&host_flows, &p->key);
	if (entry && entry->kind == FLOW_INBOUND && !flow_idle(entry, d.now)) {
		noted_change(&entry->noted, d.now, 0);
		return SENT;
	}
	d.here = (inside || !entry) && addr_is_local(&p->key.daddr);
	/* Only queries and the traffic of devices are of interest there. */
	if (d.here &&
	    ((!cfg.ndns && !info->device) || is_multicast(&p->key.daddr)))
		return SENT;
	out = datagram_out(skb, &d, entry);
	if (out == OUT_LOST)
		return LOST;
	/* queries to a neighbour's link-local address leave the host */
	if (d.here && (skb->ifindex == LOOPBACK_IFINDEX || out != OUT_RELAY))
		return out == OUT_REJECT ? REFUSED : SENT;
	if (exit_of(out))
		return leaves_by_exit(out, ifindex) ? SENT : REFUSED;
	if (!ends_here(out))
		return out == OUT_REJECT ? REFUSED : SENT;
	if (!bpf_map_lookup_elem(&uplinks, &ifindex)) {
		count(STAT_NO_RULE);
		return REFUSED;
	}
	skb->mark = cfg.mark_tproxy;
	return SENT;
}

/* Whether a connection that leaves this host should have taken another path:
 * that of a proxy, which ends here, or that of an interface which is not this
 * one or no longer exists.
 */
static __always_inline bool strays(const struct sock_info *info, __u32 ifindex)
{
	const struct held *held = &info->held;

	return held->there &&
	       (!flow_valid(held->out, held->gen) || !exit_of(held->out) ||
		!leaves_by_exit(held->out, ifindex));
}

static __always_inline int syn_egress(struct __sk_buff *skb,
				      const struct pkt *p,
				      const struct sock_info *info)
{
	return info->held.there && announce(skb, p, info->held.out) ? REFUSED :
								      SENT;
}

SEC("cgroup_skb/egress")
int host_egress(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex;
	bool tcp, inside = ifindex == LOOPBACK_IFINDEX;
	struct bpf_sock *sk = skb->sk;
	struct sock_info *info;
	struct pkt p;

	if (!sk)
		return SENT;
	sk = bpf_sk_fullsock(sk);
	if (!sk)
		return SENT;
	if (sk->protocol == IPPROTO_ICMP || sk->protocol == IPPROTO_ICMPV6)
		return !inside && tells_of_proxy(skb) ? REFUSED : SENT;
	tcp = sk->protocol == IPPROTO_TCP;
	if (tcp && inside && sk->state != BPF_TCP_SYN_SENT)
		return SENT;
	info = bpf_sk_storage_get(&sock_info, sk, NULL, 0);
	if (!inside && info && answer_astray(skb, info)) {
		count(STAT_RP_FILTER);
		return REFUSED;
	}
	if (!tcp && sk->protocol != IPPROTO_UDP)
		return SENT;
	if (tcp && !inside && info && strays(info, ifindex))
		return REFUSED;
	if (tcp && sk->state != BPF_TCP_SYN_SENT)
		return SENT;
	/* established before any program was attached */
	if (tcp && (!info || !info->connecting))
		return REFUSED;
	if (!info || info->kind == SOCK_NETNS_OTHER)
		return SENT;
	if (tcp && !inside)
		return goes_to_peer(skb, sk) ? SENT : REFUSED;
	if (parse(skb, 0, &p) != PKT_WHOLE) {
		count(STAT_MALFORMED);
		return REFUSED;
	}
	return tcp ? syn_egress(skb, &p, info) : datagram_egress(skb, &p, info);
}

/* Record the local address for replies, because sendmsg() does not know it yet.
 * If the peer arrived on the interface of an outbound, the main table would
 * choose a different one.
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

	if (!bpf_map_lookup_elem(&local_addrs, &p->key.daddr))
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

static __always_inline int datagram_ingress(struct __sk_buff *skb,
					    const struct pkt *p,
					    struct sock_info *info)
{
	struct flow nf = {}, *entry;
	__u32 now = seconds();
	struct flow_key key;
	int noted;

	flow_reverse(&key, &p->key);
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
			tell_inbound(skb, p, info);
	} else {
		return 1;
	}
	if (cfg.exits)
		note_peer(skb, &key, now);
	return 1;
}

/* Tell the relay which flow a query belongs to. */
static __always_inline int query_ingress(struct __sk_buff *skb,
					 const struct pkt *p)
{
	struct flow_key key = p->key;
	struct flow *entry = flow_arrived(&key, skb->ifindex);

	if (!entry || entry->out != OUT_RELAY)
		return 0;
	skb->priority = entry->number;
	return 1;
}

/* Record flows started by the other side, so that replies take the same path.
 * Flows started by this host keep their decision until they expire.
 */
SEC("cgroup_skb/ingress")
int host_ingress(struct __sk_buff *skb)
{
	bool inside = skb->ifindex == LOOPBACK_IFINDEX;
	struct bpf_sock *sk = skb->sk;
	struct sock_info *info;
	struct pkt p;

	/* only queries are of interest there */
	if (!sk || (inside && !cfg.ndns))
		return 1;
	sk = bpf_sk_fullsock(sk);
	if (!sk || sk->protocol != IPPROTO_UDP)
		return 1;
	info = bpf_sk_storage_get(&sock_info, sk, NULL, 0);
	if (!info ||
	    (!info->relay && (inside || info->kind == SOCK_NETNS_OTHER)))
		return 1;
	if (parse(skb, 0, &p) != PKT_WHOLE || p.key.proto != IPPROTO_UDP)
		return !info->relay;
	return info->relay ? query_ingress(skb, &p) :
			     datagram_ingress(skb, &p, info);
}

/* outbound whose interface has the source address of the packet */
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

/* Check packets leaving through the interface of an outbound. Packets of this
 * host were already checked in host_egress, except those sent by the kernel
 * without a socket, such as RSTs. These may be sent to a LAN from any address.
 * Tunnel packets do not carry an ingress interface.
 *
 * Only the first interface, the one chosen by routing, is checked. Bridges,
 * bonds and VLANs pass the packet on to a lower device; tc_index then marks it
 * as checked. Tunnels clear tc_index when encapsulating.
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

/* Whether this is the SYN of a LAN host, sent again by the daemon, see
 * announce(). Connections of this host never have the mark.
 */
static __noinline bool from_lan(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex;
	struct pkt p;

	return bpf_map_lookup_elem(&by_iif, &ifindex) &&
	       parse(skb, ETH_HLEN, &p) == PKT_WHOLE &&
	       opens_connection(skb, &p);
}

/* Redirect packets for a proxy to lo, where policy routing delivers them to the
 * socket of the proxy.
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
	/* a packet of a LAN host with this mark should never get here: the
	 * policy routing rule is missing
	 */
	framing = bpf_map_lookup_elem(&uplinks, &ifindex);
	if (skb->ingress_ifindex || !framing) {
		count(STAT_NO_RULE);
		return TCX_DROP;
	}
	if (from_lan(skb))
		return bpf_redirect(ifindex, BPF_F_INGRESS);
	if (*framing == UPLINK_IP && bpf_skb_change_head(skb, ETH_HLEN, 0))
		return TCX_DROP;
	eth.h_proto = skb_protocol(skb);
	if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0))
		return TCX_DROP;
	return bpf_redirect(LOOPBACK_IFINDEX, BPF_F_INGRESS);
}

char LICENSE[] SEC("license") = "GPL";
