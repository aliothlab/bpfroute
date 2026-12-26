// SPDX-License-Identifier: GPL-2.0-only
/* The datagrams of this host's sockets, and what every packet of theirs has to
 * pass on its way out. Its connections are decided in socket.bpf.c.
 */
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
	struct flow_event *event;

	if (entry && f->kind == FLOW_DECIDED && f->source == cookie &&
	    !flow_idle(f, now) && flow_valid(f->out, f->gen)) {
		flow_change(entry, f, now, 0);
		return f->out;
	}
	bits = identity_bits(info);
	if (info->forced) {
		nf.out = info->forced - 1;
	} else {
		rule = rule_of(bits | dst_bits(&p->key.daddr, p->key.dport,
					       IPPROTO_UDP, info->process,
					       &info->program));
		nf.out = out_of(rule);
	}
	nf.source = cookie;
	nf.gen = gen_of(nf.out);
	flow_write(&host_flows, &p->key, &nf, now, entry);
	event = event_reserve(EVENT_HOST);
	if (event) {
		event_set_sock(event, info, bits);
		event->cookie = cookie;
		event->key = p->key;
		event->rule = rule;
		event->out = nf.out;
		event_submit(event);
	}
	return nf.out;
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
	struct asker asker;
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
	info = bpf_sk_storage_get(&sock_info, sk, NULL, 0);
	/* a connection begun while nothing decided connections stays in */
	if (tcp && (!info || !info->connecting))
		return 0;
	if (!info)
		return 1;
	if (info->kind == SOCK_NETNS_OTHER)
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
			/* before the relay has the query itself */
			asker.bits = identity_bits(info);
			asker.who = info->process;
			asker.program = &info->program;
			note_query(skb, &p, &p.key.daddr, &asker);
			return 1;
		}
		return 0;
	}
	if (inside && cfg.relay_port && to.port == bpf_htons(cfg.relay_port))
		return 0;
	if (tcp)
		return 1;

	now = seconds();
	entry = flow_read(&host_flows, &p.key, &f);
	if (entry && f.kind == FLOW_INBOUND && !flow_idle(&f, now)) {
		flow_change(entry, &f, now, 0);
		return 1;
	}
	/* a flow is noted only for what leaves this host */
	if ((inside || !entry) && addr_is_local(&p.key.daddr))
		return 1;
	out = datagram_out(skb, info, &p, entry, &f, now);
	if (!proxy(out))
		return out < OUT_MAX;
	if (!bpf_map_lookup_elem(&uplinks, &ifindex)) {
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
	struct flow_event *event;
	struct pkt p;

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
	entry = flow_read(&host_flows, &key, &f);
	if (entry && f.kind == FLOW_INBOUND && !flow_idle(&f, now)) {
		flow_change(entry, &f, now, 0);
	} else if (!entry || flow_idle(&f, now)) {
		nf.kind = FLOW_INBOUND;
		nf.out = OUT_LOCAL;
		flow_write(&host_flows, &key, &nf, now, entry);
		event = p.key.dport != bpf_htons(cfg.relay_port) &&
					bpf_map_lookup_elem(&local_addrs,
							    &p.key.daddr) ?
				event_reserve(EVENT_INBOUND) :
				NULL;
		if (event) {
			event_set_sock(event, info, identity_bits(info));
			event->cookie = bpf_get_socket_cookie(skb);
			event->key = p.key;
			event_submit(event);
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
	__u32 framing;

	if (!cfg.mark_tproxy || skb->mark != cfg.mark_tproxy)
		return TCX_NEXT;
	/* a LAN host's packet with this mark and on its way out: the routing
	 * rule is gone
	 */
	if (skb->ingress_ifindex || !published(&uplinks, &ifindex, &framing)) {
		count(STAT_NO_RULE);
		return TCX_DROP;
	}
	if (framing == UPLINK_IP && bpf_skb_change_head(skb, ETH_HLEN, 0))
		return TCX_DROP;
	eth.h_proto = skb->protocol;
	if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0))
		return TCX_DROP;
	return bpf_redirect(LOOPBACK_IFINDEX, BPF_F_INGRESS);
}

char LICENSE[] SEC("license") = "GPL";
