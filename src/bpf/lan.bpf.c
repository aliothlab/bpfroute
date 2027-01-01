// SPDX-License-Identifier: GPL-2.0-or-later
/* Ingress from the interfaces in lan. Flows are decided by their first packet.
 * Packets sent to LAN hosts are not checked.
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
#include "maps.h"
#include "packet.h"
#include "policy.h"
#include "reject.h"
#include "report.h"

#define VLAN_VID_MASK 0x0fff

static __always_inline int drop(__u32 why)
{
	count(why);
	return TCX_DROP;
}

static __always_inline void frag_key(struct frag_key *k, const struct pkt *p,
				     __u32 ifindex, const struct mac *mac)
{
	__builtin_memset(k, 0, sizeof(*k));
	k->saddr = p->key.saddr;
	k->daddr = p->key.daddr;
	k->id = p->frag_id;
	k->ifindex = ifindex;
	__builtin_memcpy(k->mac, mac->a, ETH_ALEN);
	k->proto = p->frag_proto;
}

/* FLOW_FIN_* set by this packet. An RST closes both directions. */
static __always_inline __u8 closing(struct __sk_buff *skb, const struct pkt *p,
				    __u8 side)
{
	__u8 flags = tcp_flags(skb, p);

	return flags & TCP_RST ? FLOW_OVER : flags & TCP_FIN ? side : 0;
}

/* Update the time of last use and set bits. */
static __noinline void flow_note(struct flow *f, const struct flow_key *key,
				 __u32 now, __u32 bits)
{
	__u32 was = noted_change(&f->noted, now, bits);
	struct flow_event *event;

	if ((was & FLOW_OVER) == FLOW_OVER ||
	    ((was | bits) & FLOW_OVER) != FLOW_OVER)
		return;
	event = event_reserve(EVENT_CLOSED);
	if (event) {
		event->key = *key;
		event_submit(event);
	}
}

/* Reverse path filter: the source address must be routed to the ingress
 * interface. Link-local and unspecified sources are allowed, as they never
 * leave the link; local addresses are not.
 */
__noinline bool rp_filter(struct __sk_buff *skb,
			  const struct pkt *p __arg_nonnull, __u32 ifindex)
{
	const struct ip *src = &p->key.saddr;
	struct bpf_fib_lookup fib = {};
	long ret;

	fib.ifindex = ifindex;
	if (p->v6) {
		if (is_zero(src))
			return true;
		if (link_local(src))
			return !bpf_map_lookup_elem(&local_addrs, src);
		fib.family = AF_INET6;
		__builtin_memcpy(fib.ipv6_dst, src, 16);
	} else {
		if (!src->a[3])
			return true;
		fib.family = AF_INET;
		fib.ipv4_dst = src->a[3];
	}
	ret = bpf_fib_lookup(skb, &fib, sizeof(fib),
			     BPF_FIB_LOOKUP_OUTPUT | BPF_FIB_LOOKUP_SKIP_NEIGH);
	return (ret == BPF_FIB_LKUP_RET_SUCCESS ||
		ret == BPF_FIB_LKUP_RET_FRAG_NEEDED) &&
	       fib.ifindex == ifindex;
}

/* matching conditions on the source of the packet */
static __noinline __u64 lan_bits(__u32 ifindex, const struct mac *mac,
				 const struct pkt *p)
{
	__u64 *more = bpf_map_lookup_elem(&by_iif, &ifindex), bits = 0;

	if (more)
		bits |= *more;
	more = bpf_map_lookup_elem(&by_mac, mac);
	if (more)
		bits |= *more;
	if (cfg.saddr_mask)
		bits |= addr_bits(&p->key.saddr) & cfg.saddr_mask;
	return bits;
}

static __noinline void note_udp_local(const struct flow_key *k, __u64 who)
{
	struct udp_local_key key = {
		.peer = k->saddr,
		.peer_port = k->sport,
		.port = k->dport,
	};
	struct udp_local_addr *there, at = {
		.noted.state = NOTED_STATE(0, seconds()),
		.noted.source = who,
		.ip = k->daddr,
	};

	if (k->proto != IPPROTO_UDP ||
	    !bpf_map_lookup_elem(&local_addrs, &k->daddr))
		return;
	there = noted_find(&udp_local_addrs, &key);
	if (there && same_ip(&there->ip, &k->daddr)) {
		noted_change(&there->noted, seconds(), 0);
		return;
	}
	if (there)
		noted_remove(&udp_local_addrs, &key, &there->noted,
			     noted_state(&there->noted));
	noted_add(&udp_local_addrs, &key, &at);
}

static __noinline void note_verdict(const struct pkt *p, int kind,
				    const struct mac *mac,
				    struct verdict *verdict)
{
	struct verdict *there;
	struct frag_key fk;

	if (kind != PKT_FIRST)
		return;
	frag_key(&fk, p, p->key.ifindex, mac);
	verdict->noted.state = NOTED_STATE(0, seconds());
	verdict->noted.source = sender(mac);
	there = noted_find(&frag_verdicts, &fk);
	if (there && there->mark == verdict->mark &&
	    there->refused == verdict->refused) {
		noted_change(&there->noted, seconds(), 0);
		return;
	}
	if (there)
		noted_remove(&frag_verdicts, &fk, &there->noted,
			     noted_state(&there->noted));
	noted_add(&frag_verdicts, &fk, verdict);
}

static __noinline int later_fragment(struct __sk_buff *skb, const struct pkt *p,
				     const struct mac *mac)
{
	struct frag_key fk;
	struct verdict *verdict;

	frag_key(&fk, p, p->key.ifindex, mac);
	verdict = noted_find(&frag_verdicts, &fk);
	if (!verdict || noted_idle(&verdict->noted, seconds(), FRAG_IDLE))
		return addr_is_local(&p->key.daddr) ? TCX_NEXT :
						      drop(STAT_FRAG_NO_FIRST);
	if (verdict->refused)
		return TCX_DROP;
	if (verdict->mark)
		skb->mark = verdict->mark;
	return TCX_NEXT;
}

/* Whether an existing entry applies to this packet. A SYN starts a new
 * connection.
 */
static __always_inline bool flow_holds(const struct flow *f,
				       const struct pkt *p, __u64 who, bool syn,
				       __u32 now)
{
	return !syn && !(p->key.proto == IPPROTO_UDP && flow_idle(f, now)) &&
	       flow_stands(f, who, now);
}

/* ICMP errors follow the flow they refer to. Errors for proxied flows are
 * dropped: a proxy cannot receive them, and sent directly they would reveal
 * part of the content.
 */
static __noinline int about_flow(struct __sk_buff *skb, const struct pkt *p)
{
	struct pkt about = {};
	struct outbound *o;
	struct flow_key key;
	struct flow *f;

	if (addr_is_local(&p->key.daddr) || !icmp_error(skb, p, &about))
		return TCX_NEXT;
	flow_reverse(&key, &about.key);
	key.ifindex = skb->ifindex;
	f = flow_find(&lan_flows, &key);
	if (!f)
		return drop(STAT_NO_FLOW);
	if (f->out == OUT_REJECT || ends_here(f->out))
		return TCX_DROP;
	o = exit_of(f->out);
	if (o)
		skb->mark = o->mark;
	return TCX_NEXT;
}

/* mark of an outbound, used by policy routing and the firewall */
static __always_inline __u32 mark_of(__u8 out)
{
	struct outbound *o = exit_of(out);

	return o ? o->mark : ends_here(out) ? cfg.mark_tproxy : cfg.mark_direct;
}

/* a packet of a LAN host and its context */
struct arrival {
	const struct pkt *p;
	const struct mac *mac;
	int kind;
	__u32 now;
	__u64 who;
	__u64 from;
	bool hijacked;
};

/* VLAN ID other than 0, which belongs to another interface */
static __always_inline bool of_another_vlan(const struct __sk_buff *skb)
{
	return skb->vlan_present && (skb->vlan_tci & VLAN_VID_MASK);
}

/* the stack would remove the second tag later */
static __always_inline bool tagged_twice(const struct __sk_buff *skb)
{
	return skb_protocol(skb) == bpf_htons(ETH_P_8021Q) ||
	       skb_protocol(skb) == bpf_htons(ETH_P_8021AD);
}

static __always_inline void tell_lan_flow(const struct arrival *in,
					  const struct flow *f, __u32 rule)
{
	struct flow_event *event = event_reserve(EVENT_LAN);

	if (!event)
		return;
	event->bits = in->from;
	event->key = in->p->key;
	event->mac = *in->mac;
	event->rule = rule;
	event->out = f->out;
	event_submit(event);
}

static __always_inline void lan_flow_begun(const struct arrival *in,
					   const struct flow *f, __u32 rule)
{
	/* the routing table of the outbound returns unreachable */
	if (exit_of(f->out) && !exit_ifindex(f->out))
		count(STAT_OIF_DOWN);
	if (f->out != OUT_RELAY)
		tell_lan_flow(in, f, rule);
}

/* Decide a new flow. Returns false if the packet must be dropped. */
static __always_inline bool lan_flow_begin(struct __sk_buff *skb,
					   const struct arrival *in,
					   __u64 matched, struct flow *there,
					   struct flow *f)
{
	const struct asker asker = {
		.bits = in->from,
		.who = in->who,
		.ifindex = in->p->key.ifindex,
	};
	__u32 rule = RULE_MAX;
	bool moved;
	int noted;

	if (in->hijacked) {
		f->out = OUT_RELAY;
	} else {
		rule = rule_of(matched | content_bits(skb, in->p));
		f->out = out_of(rule);
	}
	f->gen = gen_of(f->out);
	moved = there && (there->out != f->out || there->gen != f->gen);
	if ((moved && !flow_moved(&in->p->key)) ||
	    (in->hijacked && !flow_number(f, &asker)))
		return false;
	f->noted.source = in->who;
	noted = flow_write(&lan_flows, &in->p->key, f, in->now, there);
	if (noted == FLOW_LOST)
		return false;
	if (noted == FLOW_BEGUN)
		lan_flow_begun(in, f, rule);
	/* The daemon might delete an entry created by this SYN, and the kernel
	 * would then reset the connection. Wait for the next SYN.
	 */
	return !moved || in->p->key.proto != IPPROTO_TCP;
}

/* quiet: a response was already sent for this flow within the current second */
static __always_inline int lan_verdict(struct __sk_buff *skb,
				       const struct arrival *in,
				       const struct flow *f, bool quiet)
{
	struct verdict verdict = {};

	if (f->out == OUT_REJECT)
		verdict.refused = 1;
	else
		verdict.mark = mark_of(f->out);
	note_verdict(in->p, in->kind, in->mac, &verdict);
	/* at most one response per second and flow */
	if (verdict.refused)
		return quiet ? TCX_DROP : reject(skb, in->p, in->kind, in->mac);
	if (verdict.mark)
		skb->mark = verdict.mark;
	return TCX_NEXT;
}

/* Whether the daemon sent this SYN again, see announce(). A packet that arrives
 * on an interface has no mark yet.
 */
static __always_inline bool was_announced(struct __sk_buff *skb)
{
	if (!skb->mark || skb->mark != cfg.mark_tproxy)
		return false;
	skb->mark = 0;
	return true;
}

/* packet with ports */
static __always_inline int lan_flow(struct __sk_buff *skb, struct arrival *in)
{
	const struct pkt *p = in->p;
	bool tcp = p->key.proto == IPPROTO_TCP;
	bool syn = opens_connection(skb, p), quiet = false;
	bool here;
	bool ready = syn && was_announced(skb);
	struct flow f = {}, *entry = flow_find(&lan_flows, &p->key);
	struct verdict pass = {};
	__u64 matched;

	if (entry && flow_holds(entry, p, in->who, syn && !ready, in->now)) {
		quiet = NOTED_SEEN(noted_state(&entry->noted)) == in->now;
		flow_note(entry, &p->key, in->now,
			  tcp && !syn ? FLOW_ANSWERED |
						closing(skb, p, FLOW_FIN_ORIG) :
					0);
		copy_aligned(&f, entry, sizeof(f), 8);
		return lan_verdict(skb, in, &f, quiet);
	}
	if (!rp_filter(skb, p, p->key.ifindex))
		return drop(STAT_RP_FILTER);
	here = addr_is_local(&p->key.daddr);
	if (tcp && !syn && !here) {
		count(STAT_NO_FLOW);
		return reject(skb, p, in->kind, in->mac);
	}
	in->from = lan_bits(p->key.ifindex, in->mac, p);
	matched = in->from | dst_bits(&p->key.daddr, p->key.dport, p->key.proto,
				      in->who, NULL);
	in->hijacked = skb->pkt_type == PACKET_HOST && hijacks(matched);
	if (here && !in->hijacked) {
		note_udp_local(&p->key, in->who);
		note_verdict(p, in->kind, in->mac, &pass);
		return TCX_NEXT;
	}
	if (!lan_flow_begin(skb, in, matched, entry, &f))
		return TCX_DROP;
	if (skb->pkt_type == PACKET_HOST && announce(skb, p, f.out))
		return TCX_DROP;
	return lan_verdict(skb, in, &f, false);
}

SEC("tcx/ingress")
int lan_ingress(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex;
	struct mac mac = {};
	struct arrival in;
	struct pkt p;
	int kind;

	if (!bpf_map_lookup_elem(&by_iif, &ifindex))
		return TCX_NEXT;
	/* multicast of this host, looped back without a MAC header */
	if (skb->pkt_type == PACKET_LOOPBACK)
		return TCX_NEXT;
	/* May have been set by a container, see may_leave(). */
	if (cfg.exits)
		skb->tc_index = 0;
	if (of_another_vlan(skb))
		return TCX_NEXT;
	if (tagged_twice(skb))
		return drop(STAT_MALFORMED);
	kind = parse(skb, ETH_HLEN, &p);
	if (kind == PKT_OTHER)
		return about_flow(skb, &p);
	if (kind == PKT_BAD ||
	    bpf_skb_load_bytes(skb, ETH_ALEN, mac.a, ETH_ALEN))
		return drop(STAT_MALFORMED);
	p.key.ifindex = ifindex;
	if (kind == PKT_REST)
		return later_fragment(skb, &p, &mac);
	in = (struct arrival){
		.p = &p,
		.mac = &mac,
		.kind = kind,
		.now = seconds(),
		.who = sender(&mac),
	};
	return lan_flow(skb, &in);
}

SEC("tcx/egress")
int lan_egress(struct __sk_buff *skb)
{
	struct flow_key key;
	struct flow *f;
	struct pkt p;
	__u8 done;

	if (parse(skb, ETH_HLEN, &p) != PKT_WHOLE)
		return TCX_NEXT;
	flow_reverse(&key, &p.key);
	key.ifindex = skb->ifindex;
	done = closing(skb, &p, FLOW_FIN_REPLY);
	f = done ? flow_lookup(&lan_flows, &key) : NULL;
	if (f)
		flow_note(f, &key, NOTED_SEEN(noted_state(&f->noted)), done);
	return TCX_NEXT;
}

char LICENSE[] SEC("license") = "GPL";
