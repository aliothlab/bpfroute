// SPDX-License-Identifier: GPL-2.0-only
#include "events.h"
#include "flow.h"
#include "reject.h"
#include "takeover.h"

#define VLAN_VID_MASK 0x0fff

/* what the later fragments of a packet get */
struct fate {
	__u32 mark;
	__u32 refused;
	__u64 csum;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct frag_key);
	__type(value, struct fate);
} frags SEC(".maps");

static __always_inline int drop(__u32 why)
{
	count(why);
	return TCX_DROP;
}

static __always_inline int rewrite(struct __sk_buff *skb, const struct pkt *p,
				   bool source, const struct ip *ip,
				   __be16 port)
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

static __always_inline void finish(struct flow *entry, const struct flow *f,
				   const struct flow_key *key, __u8 done)
{
	__u32 over = f->over | done;
	struct seen *s;

	if (over == f->over)
		return;
	entry->over = over;
	s = over == FLOW_OVER ? see(SEEN_CLOSED) : NULL;
	if (s) {
		s->key = *key;
		tell(s);
	}
}

/* A guest speaks from an address that is routed to its interface. Link-local
 * and unspecified sources never leave the link.
 */
static __always_inline bool routed_back(struct __sk_buff *skb,
					const struct pkt *p, __u32 ifindex)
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

/* the conditions on where a guest's packet comes from that hold */
static __always_inline __u64 guest_bits(__u64 iif_bits, const struct mac *mac,
					const struct pkt *p)
{
	__u64 *more = bpf_map_lookup_elem(&by_mac, mac);
	__u64 bits = more ? iif_bits | *more : iif_bits;

	if (cfg.saddr_mask)
		bits |= addr_bits(&p->key.saddr) & cfg.saddr_mask;
	return bits;
}

static __always_inline void note_asked_at(const struct flow_key *k)
{
	struct asked_at key = {
		.peer = k->saddr,
		.peer_port = k->sport,
		.port = k->dport,
	};
	struct own_addr at;

	if (k->proto != IPPROTO_UDP ||
	    !bpf_map_lookup_elem(&local_addrs, &k->daddr))
		return;
	if (lru_lookup(&asked_at, &key, &at) && same_ip(&at.ip, &k->daddr))
		return;
	at.ip = k->daddr;
	lru_update(&asked_at, &key, &at, BPF_ANY);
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
static __always_inline void send_to_relay(struct flow *nf, const struct pkt *p)
{
	__u32 ifindex = p->key.ifindex;
	struct dev_addrs *dev = bpf_map_lookup_elem(&dev_addrs, &ifindex);
	struct flow_key back_key = p->key;
	struct flow back = {};

	nf->out = OUT_REJECT;
	if (dev)
		nf->to.ip = p->v6 ? dev->v6 : dev->v4;
	if (is_zero(&nf->to.ip)) {
		count(STAT_QUERY_DROPPED);
		return;
	}
	nf->to.port = bpf_htons(cfg.relay_port);
	nf->out = OUT_LOCAL;
	nf->kind = FLOW_NAT;
	back_key.daddr = nf->to.ip;
	back_key.dport = nf->to.port;
	back.out = OUT_LOCAL;
	back.to.ip = p->key.daddr;
	back.to.port = p->key.dport;
	lru_update(&dns_back, &back_key, &back, BPF_ANY);
}

static __always_inline void note_query(const struct pkt *p, __u64 bits,
				       const struct mac *mac)
{
	struct seen *s;

	note_asker(p, bits, sender(mac));
	s = see(SEEN_ASK);
	if (s) {
		s->bits = bits;
		s->key = p->key;
		s->mac = *mac;
		tell(s);
	}
}

static __always_inline void note_fate(const struct pkt *p, int kind,
				      const struct mac *mac, struct fate *fate)
{
	struct frag_key fk;

	if (kind != PKT_FIRST)
		return;
	frag_key(&fk, p, p->key.ifindex, mac);
	lru_update(&frags, &fk, fate, BPF_ANY);
}

static __always_inline int later_fragment(struct __sk_buff *skb,
					  const struct pkt *p,
					  const struct mac *mac)
{
	struct frag_key fk;
	struct fate fate;

	frag_key(&fk, p, p->key.ifindex, mac);
	if (!lru_lookup(&frags, &fk, &fate))
		return stays_here(&p->key.daddr) ? TCX_NEXT :
						   drop(STAT_FRAG_NO_FIRST);
	if (fate.refused)
		return TCX_DROP;
	if (fate.mark)
		skb->mark = fate.mark;
	return TCX_NEXT;
}

SEC("tcx/ingress")
int guest_ingress(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex, rule = RULE_MAX, now;
	bool here, syn, quiet = false;
	struct flow f = {}, *entry;
	struct fate fate = {};
	__u64 *iif, bits, truth;
	struct mac mac = {};
	struct seen *s;
	struct pkt p;
	int kind;

	iif = bpf_map_lookup_elem(&by_iif, &ifindex);
	if (!iif)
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
	entry = syn ? NULL : flow_of(&guest_flows, &p.key, &f);
	if (entry &&
	    (f.source != sender(&mac) ||
	     (p.key.proto == IPPROTO_UDP && idle(&f, now)) ||
	     (f.kind == FLOW_NAT && f.to.port != bpf_htons(cfg.relay_port))))
		entry = NULL;
	if (entry) {
		quiet = f.seen == now;
		touch(entry, &f, now);
		finish(entry, &f, &p.key, closing(skb, &p, FLOW_GUEST_DONE));
	} else {
		if (!routed_back(skb, &p, ifindex))
			return drop(STAT_RP_FILTER);
		here = stays_here(&p.key.daddr);
		if (p.key.proto == IPPROTO_TCP && !syn && !here) {
			count(STAT_NO_FLOW);
			return reject(skb, &p, kind, &mac);
		}
		bits = guest_bits(*iif, &mac, &p);
		truth = bits | dst_bits(&p.key.daddr, p.key.dport, p.key.proto,
					sender(&mac), true);
		__builtin_memset(&f, 0, sizeof(f));
		if (hijacks(truth)) {
			send_to_relay(&f, &p);
		} else if (here) {
			note_asked_at(&p.key);
			note_fate(&p, kind, &mac, &fate);
			return TCX_NEXT;
		} else {
			rule = rule_of(truth);
			f.out = out_of(rule);
			f.gen = gen_of(f.out);
		}
		f.source = sender(&mac);
		f.seen = now;
		lru_update(&guest_flows, &p.key, &f, BPF_ANY);
		s = f.kind == FLOW_NAT ? NULL : see(SEEN_GUEST);
		if (s) {
			s->bits = bits;
			s->key = p.key;
			s->mac = mac;
			s->rule = rule;
			s->out = f.out;
			tell(s);
		}
	}

	if (f.kind == FLOW_NAT) {
		if (kind != PKT_WHOLE)
			return drop(STAT_QUERY_DROPPED);
		note_query(&p, guest_bits(*iif, &mac, &p), &mac);
		if (rewrite(skb, &p, false, &f.to.ip, f.to.port))
			return drop(STAT_QUERY_DROPPED);
		fate.mark = cfg.mark_hijack;
	} else if (f.out >= OUT_MAX) {
		fate.refused = 1;
	} else {
		fate.mark = proxy(f.out) ? cfg.mark_tproxy : cfg.mark_direct;
	}
	note_fate(&p, kind, &mac, &fate);
	/* a flow that is refused is told so once a second at most */
	if (fate.refused)
		return quiet ? TCX_DROP : reject(skb, &p, kind, &mac);
	if (fate.mark)
		skb->mark = fate.mark;
	return TCX_NEXT;
}

SEC("tcx/egress")
int guest_egress(struct __sk_buff *skb)
{
	struct flow_key key;
	struct flow *entry, f;
	struct pkt p;
	__u8 done;

	if (parse(skb, ETH_HLEN, &p) != PKT_WHOLE)
		return TCX_NEXT;
	reverse(&key, &p.key);
	key.ifindex = skb->ifindex;
	if (cfg.relay_port && p.key.sport == bpf_htons(cfg.relay_port)) {
		if (lru_lookup(&dns_back, &key, &f))
			return rewrite(skb, &p, true, &f.to.ip, f.to.port) ?
				       TCX_DROP :
				       TCX_NEXT;
	}
	done = closing(skb, &p, FLOW_PEER_DONE);
	entry = done ? flow_of(&guest_flows, &key, &f) : NULL;
	if (entry)
		finish(entry, &f, &key, done);
	return TCX_NEXT;
}

char LICENSE[] SEC("license") = "GPL";
