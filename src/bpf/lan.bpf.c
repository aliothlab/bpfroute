// SPDX-License-Identifier: GPL-2.0-only
/* The packets of the hosts on the interfaces in lan: judged where they come in,
 * by the first of a flow. What goes back to them is not judged.
 */
#include "events.h"
#include "flow.h"
#include "reject.h"
#include "takeover.h"

#define VLAN_VID_MASK 0x0fff

/* what the later fragments of a packet get */
struct verdict {
	__u32 mark;
	__u32 refused;
	__u64 id;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct frag_key);
	__type(value, ENTRY(struct verdict, struct frag_key));
} frag_verdicts SEC(".maps");

static __always_inline int drop(__u32 why)
{
	count(why);
	return TCX_DROP;
}

static __noinline int rewrite(struct __sk_buff *skb, const struct pkt *p,
			      bool source, const struct ip *ip, __be16 port)
{
	const struct ip *old_ip = source ? &p->key.saddr : &p->key.daddr;
	__be16 old_port = source ? p->key.sport : p->key.dport;
	bool udp = p->key.proto == IPPROTO_UDP;
	__u32 sum = p->l4 + (udp ? 6 : 16);
	__u64 zero0 = udp ? BPF_F_MARK_MANGLED_0 : 0;
	__s64 diff;

	if (p->v6) {
		diff = bpf_csum_diff((__be32 *)old_ip, 16, (__be32 *)ip, 16, 0);
		if (diff < 0 ||
		    bpf_l4_csum_replace(skb, sum, 0, diff,
					BPF_F_PSEUDO_HDR | BPF_F_IPV6 |
						zero0) ||
		    bpf_skb_store_bytes(skb, p->l3 + (source ? 8 : 24), ip, 16,
					0))
			return -1;
	} else if (old_ip->a[3] != ip->a[3]) {
		if (bpf_l4_csum_replace(skb, sum, old_ip->a[3], ip->a[3],
					BPF_F_PSEUDO_HDR | zero0 | 4) ||
		    bpf_l3_csum_replace(skb, p->l3 + 10, old_ip->a[3], ip->a[3],
					4) ||
		    bpf_skb_store_bytes(skb, p->l3 + (source ? 12 : 16),
					&ip->a[3], 4, 0))
			return -1;
	}
	if (old_port != port) {
		if (bpf_l4_csum_replace(skb, sum, old_port, port, zero0 | 2) ||
		    bpf_skb_store_bytes(skb, p->l4 + (source ? 0 : 2), &port, 2,
					0))
			return -1;
	}
	return 0;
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

/* A reset ends both directions. */
static __always_inline __u8 closing(struct __sk_buff *skb, const struct pkt *p,
				    __u8 side)
{
	__u8 flags = tcp_flags(skb, p);

	return flags & TCP_RST ? FLOW_OVER : flags & TCP_FIN ? side : 0;
}

static __noinline void flow_note(struct flow *entry, const struct flow *f,
				 const struct flow_key *key, __u32 now,
				 __u8 done)
{
	struct flow_event *event;

	if (!flow_change(entry, f, now, done))
		return;
	event = event_reserve(EVENT_CLOSED);
	if (event) {
		event->key = *key;
		event_submit(event);
	}
}

/* A LAN host speaks from an address that is routed to its interface. Link-local
 * and unspecified sources never leave the link.
 */
static __noinline bool rp_filter(struct __sk_buff *skb, const struct pkt *p,
				 __u32 ifindex)
{
	const struct ip *src = &p->key.saddr;
	struct bpf_fib_lookup fib = {};
	long ret;

	fib.ifindex = ifindex;
	if (p->v6) {
		if (is_zero(src) || (bpf_ntohl(src->a[0]) >> 22) == 0x3fa)
			return true;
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

/* the conditions on where a LAN host's packet comes from that hold */
static __noinline __u64 lan_bits(__u32 ifindex, const struct mac *mac,
				 const struct pkt *p)
{
	__u64 *more = bpf_map_lookup_elem(&by_mac, mac), bits = 0;

	published(&by_iif, &ifindex, &bits);
	if (more)
		bits |= *more;
	if (cfg.saddr_mask)
		bits |= addr_bits(&p->key.saddr) & cfg.saddr_mask;
	return bits;
}

static __noinline void note_udp_local(const struct flow_key *k)
{
	struct udp_local_key key = {
		.peer = k->saddr,
		.peer_port = k->sport,
		.port = k->dport,
	};
	struct udp_local_addr at;
	bool known;

	if (k->proto != IPPROTO_UDP ||
	    !bpf_map_lookup_elem(&local_addrs, &k->daddr))
		return;
	known = entry_read(&udp_local_addrs, &key, &at);
	if (known && same_ip(&at.ip, &k->daddr))
		return;
	at.ip = k->daddr;
	entry_write(&udp_local_addrs, &key, &at, known ? BPF_ANY : BPF_NOEXIST);
}

static __always_inline __u64 sender(const struct mac *mac)
{
	__u64 id = 0;

	__builtin_memcpy(&id, mac->a, ETH_ALEN);
	return id;
}

/* A rule of dns takes the query over: it goes to the relay, by the address of
 * this host on the interface it came in on.
 */
static __noinline void send_to_relay(struct flow *nf, const struct pkt *p)
{
	__u32 ifindex = p->key.ifindex;
	struct dev_addrs dev;

	nf->out = OUT_REJECT;
	if (published(&dev_addrs, &ifindex, &dev))
		nf->to.ip = p->v6 ? dev.v6 : dev.v4;
	if (is_zero(&nf->to.ip)) {
		count(STAT_QUERY_DROPPED);
		return;
	}
	nf->to.port = bpf_htons(cfg.relay_port);
	nf->out = OUT_LOCAL;
	nf->kind = FLOW_NAT;
}

/* what the answers to the query must seem to come from; to: the relay */
static __noinline void note_nat(const struct pkt *p, const struct endpoint *to)
{
	struct flow_key key = p->key;
	struct flow back;
	bool known;

	key.daddr = to->ip;
	key.dport = to->port;
	known = flow_read(&dns_nat, &key, &back);
	if (known && same_ip(&back.to.ip, &p->key.daddr) &&
	    back.to.port == p->key.dport)
		return;
	__builtin_memset(&back, 0, sizeof(back));
	back.out = OUT_LOCAL;
	back.to.ip = p->key.daddr;
	back.to.port = p->key.dport;
	flow_write(&dns_nat, &key, &back, 0, known);
}

static __noinline void note_verdict(const struct pkt *p, int kind,
				    const struct mac *mac,
				    struct verdict *verdict)
{
	struct frag_key fk;

	if (kind != PKT_FIRST)
		return;
	frag_key(&fk, p, p->key.ifindex, mac);
	entry_write(&frag_verdicts, &fk, verdict, BPF_ANY);
}

static __noinline int later_fragment(struct __sk_buff *skb, const struct pkt *p,
				     const struct mac *mac)
{
	struct frag_key fk;
	struct verdict verdict;

	frag_key(&fk, p, p->key.ifindex, mac);
	if (!entry_read(&frag_verdicts, &fk, &verdict))
		return addr_is_local(&p->key.daddr) ? TCX_NEXT :
						      drop(STAT_FRAG_NO_FIRST);
	if (verdict.refused)
		return TCX_DROP;
	if (verdict.mark)
		skb->mark = verdict.mark;
	return TCX_NEXT;
}

SEC("tcx/ingress")
int lan_ingress(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex, rule = RULE_MAX, now;
	bool here, syn, stale, quiet = false;
	struct flow f = {}, *entry;
	struct verdict verdict = {};
	struct asker asker = {};
	__u64 bits, matched;
	struct mac mac = {};
	struct flow_event *event;
	struct pkt p;
	int kind;

	if (!bpf_map_lookup_elem(&by_iif, &ifindex))
		return TCX_NEXT;
	/* a tag with a number belongs to an interface of its own; one behind
	 * another would be taken off after this
	 */
	if (skb->vlan_present && (skb->vlan_tci & VLAN_VID_MASK))
		return TCX_NEXT;
	if (skb->protocol == bpf_htons(ETH_P_8021Q) ||
	    skb->protocol == bpf_htons(ETH_P_8021AD))
		return drop(STAT_MALFORMED);
	kind = parse(skb, ETH_HLEN, &p);
	if (kind == PKT_OTHER)
		return TCX_NEXT;
	if (kind == PKT_BAD ||
	    bpf_skb_load_bytes(skb, ETH_ALEN, mac.a, ETH_ALEN))
		return drop(STAT_MALFORMED);
	p.key.ifindex = ifindex;
	if (kind == PKT_REST)
		return later_fragment(skb, &p, &mac);

	now = seconds();
	syn = opens_connection(skb, &p);
	entry = syn ? NULL : flow_read(&lan_flows, &p.key, &f);
	/* it may just be given another entry, for a SYN that came twice */
	if (!entry && !syn && p.key.proto == IPPROTO_TCP)
		entry = flow_read(&lan_flows, &p.key, &f);
	stale = syn || entry;
	if (entry &&
	    (!flow_valid(f.out, f.gen) || f.source != sender(&mac) ||
	     (p.key.proto == IPPROTO_UDP && flow_idle(&f, now)) ||
	     (f.kind == FLOW_NAT && f.to.port != bpf_htons(cfg.relay_port))))
		entry = NULL;
	if (entry) {
		quiet = FLOW_SEEN(f.state) == now;
		flow_note(entry, &f, &p.key, now,
			  closing(skb, &p, FLOW_FIN_ORIG));
	} else {
		if (!rp_filter(skb, &p, ifindex))
			return drop(STAT_RP_FILTER);
		here = addr_is_local(&p.key.daddr);
		if (p.key.proto == IPPROTO_TCP && !syn && !here) {
			count(STAT_NO_FLOW);
			return reject(skb, &p, kind, &mac);
		}
		bits = lan_bits(ifindex, &mac, &p);
		matched = bits | dst_bits(&p.key.daddr, p.key.dport,
					  p.key.proto, sender(&mac), NULL);
		__builtin_memset(&f, 0, sizeof(f));
		if (hijacks(matched)) {
			send_to_relay(&f, &p);
			if (f.kind == FLOW_NAT)
				note_nat(&p, &f.to);
		} else if (here) {
			note_udp_local(&p.key);
			note_verdict(&p, kind, &mac, &verdict);
			return TCX_NEXT;
		} else {
			rule = rule_of(matched);
			f.out = out_of(rule);
			f.gen = gen_of(f.out);
		}
		f.source = sender(&mac);
		flow_write(&lan_flows, &p.key, &f, now, stale);
		event = f.kind == FLOW_NAT ? NULL : event_reserve(EVENT_LAN);
		if (event) {
			event->bits = bits;
			event->key = p.key;
			event->mac = mac;
			event->rule = rule;
			event->out = f.out;
			event_submit(event);
		}
	}

	if (f.kind == FLOW_NAT) {
		if (kind != PKT_WHOLE)
			return drop(STAT_QUERY_DROPPED);
		asker.bits = lan_bits(ifindex, &mac, &p);
		asker.who = sender(&mac);
		note_query(skb, &p, &f.to.ip, &asker);
		if (rewrite(skb, &p, false, &f.to.ip, f.to.port))
			return drop(STAT_QUERY_DROPPED);
		verdict.mark = cfg.mark_hijack;
	} else if (f.out >= OUT_MAX) {
		verdict.refused = 1;
	} else {
		verdict.mark = proxy(f.out) ? cfg.mark_tproxy : cfg.mark_direct;
	}
	note_verdict(&p, kind, &mac, &verdict);
	/* a flow that is refused is told so once a second at most */
	if (verdict.refused)
		return quiet ? TCX_DROP : reject(skb, &p, kind, &mac);
	if (verdict.mark)
		skb->mark = verdict.mark;
	return TCX_NEXT;
}

SEC("tcx/egress")
int lan_egress(struct __sk_buff *skb)
{
	struct flow_key key;
	struct flow *entry, f;
	struct pkt p;
	__u8 done;

	if (parse(skb, ETH_HLEN, &p) != PKT_WHOLE)
		return TCX_NEXT;
	flow_reverse(&key, &p.key);
	key.ifindex = skb->ifindex;
	if (cfg.relay_port && p.key.sport == bpf_htons(cfg.relay_port)) {
		if (flow_read(&dns_nat, &key, &f))
			return rewrite(skb, &p, true, &f.to.ip, f.to.port) ?
				       TCX_DROP :
				       TCX_NEXT;
	}
	done = closing(skb, &p, FLOW_FIN_REPLY);
	entry = done ? flow_lookup(&lan_flows, &key, &f) : NULL;
	if (entry)
		flow_note(entry, &f, &key, FLOW_SEEN(f.state), done);
	return TCX_NEXT;
}

char LICENSE[] SEC("license") = "GPL";
