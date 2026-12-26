// SPDX-License-Identifier: GPL-2.0-only
#include "identity.h"
#include "events.h"
#include "flow.h"

/* The outbound of a datagram, decided once per flow. */
static __always_inline __u8 datagram_out(struct __sk_buff *skb,
					 struct sock_info *info,
					 const struct pkt *p,
					 struct flow *entry,
					 const struct flow *f, __u32 now)
{
	__u64 cookie = bpf_get_socket_cookie(skb), bits;
	struct flow nf = {};
	__u32 rule = RULE_MAX;
	struct seen *s;

	if (entry && f->kind == FLOW_DECIDED && f->source == cookie &&
	    !idle(f, now) && current(f->out, f->gen)) {
		touch(entry, f, now);
		return f->out;
	}
	bits = identity_bits(info);
	if (info->forced) {
		nf.out = info->forced - 1;
	} else {
		rule = rule_of(bits | dst_bits(&p->key.daddr, p->key.dport,
					       IPPROTO_UDP, info->cgroup,
					       false));
		nf.out = out_of(rule);
	}
	nf.source = cookie;
	nf.seen = now;
	nf.gen = gen_of(nf.out);
	lru_update(&host_flows, &p->key, &nf, BPF_ANY);
	s = see(SEEN_HOST);
	if (s) {
		seen_by(s, info, bits);
		s->cookie = cookie;
		s->key = p->key;
		s->rule = rule;
		s->out = nf.out;
		tell(s);
	}
	return nf.out;
}

/* The relay hears whose query it is before the query is there. */
static __always_inline void note_query(struct sock_info *info,
				       const struct pkt *p)
{
	__u64 bits = identity_bits(info);
	struct seen *s;

	note_asker(p, bits, info->cgroup);
	s = see(SEEN_ASK);
	if (s) {
		seen_by(s, info, bits);
		s->key = p->key;
		tell(s);
	}
}

SEC("cgroup_skb/egress")
int host_egress(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex, now;
	bool tcp, inside = ifindex == LOOPBACK_IFINDEX;
	struct bpf_sock *sk = skb->sk;
	struct sock_info *info;
	struct flow *entry, f;
	struct endpoint to;
	struct pkt p;
	__u8 out;

	if (!sk)
		return 1;
	sk = bpf_sk_fullsock(sk);
	if (!sk)
		return 1;
	tcp = sk->protocol == IPPROTO_TCP;
	if (tcp ? sk->state != BPF_TCP_SYN_SENT : sk->protocol != IPPROTO_UDP)
		return 1;
	info = bpf_sk_storage_get(&socks, sk, NULL, 0);
	/* a connection begun while nothing decided connections stays in */
	if (tcp && (!info || !info->connecting))
		return 0;
	if (!info)
		return 1;
	if (info->kind == SOCK_ELSEWHERE)
		return 1;
	if (tcp && !inside)
		return !info->hijacked;
	if (parse(skb, 0, &p) != PKT_WHOLE) {
		count(STAT_MALFORMED);
		return 0;
	}
	to.ip = p.key.daddr;
	to.port = p.key.dport;
	to.pad = 0;
	if (info->hijacked && same_addr(&to, &info->relay)) {
		if (inside && to.port == bpf_htons(cfg.relay_port)) {
			note_query(info, &p);
			return 1;
		}
		return 0;
	}
	if (inside && cfg.relay_port && to.port == bpf_htons(cfg.relay_port))
		return 0;
	if (tcp)
		return 1;

	now = seconds();
	entry = lru_lookup(&host_flows, &p.key, &f);
	if (entry && f.kind == FLOW_INBOUND && !idle(&f, now)) {
		touch(entry, &f, now);
		return 1;
	}
	/* a flow is noted only for what leaves this host */
	if ((inside || !entry) && stays_here(&p.key.daddr))
		return 1;
	out = datagram_out(skb, info, &p, entry, &f, now);
	if (!proxy(out))
		return out < OUT_MAX;
	if (!bpf_map_lookup_elem(&armed, &ifindex)) {
		count(STAT_NO_RULE);
		return 0;
	}
	skb->mark = cfg.mark_tproxy;
	return 1;
}

/* What somebody else started must be answered the way it came in. A flow this
 * host started stays as decided whatever comes in for it, until it has been
 * silent for long enough to count as over.
 */
SEC("cgroup_skb/ingress")
int host_ingress(struct __sk_buff *skb)
{
	struct bpf_sock *sk = skb->sk;
	struct flow nf = {}, f, *entry;
	struct sock_info *info;
	__u32 now = seconds();
	struct flow_key key;
	struct seen *s;
	struct pkt p;

	if (!sk || skb->ifindex == LOOPBACK_IFINDEX)
		return 1;
	sk = bpf_sk_fullsock(sk);
	if (!sk || sk->protocol != IPPROTO_UDP)
		return 1;
	info = bpf_sk_storage_get(&socks, sk, NULL, 0);
	if (!info)
		return 1;
	if (info->kind == SOCK_ELSEWHERE)
		return 1;
	if (parse(skb, 0, &p) != PKT_WHOLE || p.key.proto != IPPROTO_UDP)
		return 1;
	reverse(&key, &p.key);
	entry = lru_lookup(&host_flows, &key, &f);
	if (entry && f.kind == FLOW_INBOUND && !idle(&f, now)) {
		touch(entry, &f, now);
	} else if (!entry || idle(&f, now)) {
		nf.kind = FLOW_INBOUND;
		nf.seen = now;
		nf.out = OUT_LOCAL;
		lru_update(&host_flows, &key, &nf,
			   entry ? BPF_ANY : BPF_NOEXIST);
		s = p.key.dport != bpf_htons(cfg.relay_port) &&
				    bpf_map_lookup_elem(&local_addrs,
							&p.key.daddr) ?
			    see(SEEN_INBOUND) :
			    NULL;
		if (s) {
			seen_by(s, info, identity_bits(info));
			s->cookie = bpf_get_socket_cookie(skb);
			s->key = p.key;
			tell(s);
		}
	}
	return 1;
}

/* What is meant for a proxy turns back into this host, where the routing rule
 * takes it to the proxy's socket.
 */
SEC("tcx/egress")
int uplink_egress(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex;
	struct ethhdr eth = {};
	__u8 *how;

	if (!cfg.mark_tproxy || skb->mark != cfg.mark_tproxy)
		return TCX_NEXT;
	/* a guest's packet with this mark and on its way out: the routing
	 * rule is gone
	 */
	how = bpf_map_lookup_elem(&armed, &ifindex);
	if (skb->ingress_ifindex || !how) {
		count(STAT_NO_RULE);
		return TCX_DROP;
	}
	if (*how == ARMED_IP && bpf_skb_change_head(skb, ETH_HLEN, 0))
		return TCX_DROP;
	eth.h_proto = skb->protocol;
	if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0))
		return TCX_DROP;
	return bpf_redirect(LOOPBACK_IFINDEX, BPF_F_INGRESS);
}

char LICENSE[] SEC("license") = "GPL";
