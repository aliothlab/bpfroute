// SPDX-License-Identifier: GPL-2.0-only
/* The datagrams of this host's sockets, and what every packet of theirs has to
 * pass on its way out. Its connections are decided in socket.bpf.c.
 */
#include "identity.h"
#include "events.h"
#include "flow.h"

/* What the kernel takes from a program that decides over what is sent. The last
 * is a packet that is lost on the way, not one that may not go: who sent it is
 * not told.
 */
enum { REFUSED, SENT, LOST };

/* The outbound of a datagram, decided once per flow; OUT_LOST if that cannot be
 * noted.
 */
#define OUT_LOST 0xfd

static __always_inline __u8 datagram_out(struct __sk_buff *skb,
					 struct sock_info *info,
					 const struct pkt *p,
					 struct flow *entry, __u32 now)
{
	__u64 cookie = bpf_get_socket_cookie(skb), bits;
	struct flow nf = {};
	__u32 rule = RULE_MAX;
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
		rule = rule_of(bits | dst_bits(&p->key.daddr, p->key.dport,
					       IPPROTO_UDP, info->process,
					       &info->program));
		nf.out = out_of(rule);
	}
	nf.noted.source = cookie;
	nf.gen = gen_of(nf.out);
	noted = flow_write(&host_flows, &p->key, &nf, now, entry);
	if (noted == FLOW_LOST)
		return OUT_LOST;
	event = noted == FLOW_BEGUN ? event_reserve(EVENT_HOST) : NULL;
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
	struct flow *entry;
	struct endpoint to;
	struct asker asker;
	struct pkt p;
	__u8 out;

	if (!sk)
		return SENT;
	sk = bpf_sk_fullsock(sk);
	if (!sk)
		return SENT;
	tcp = sk->protocol == IPPROTO_TCP;
	if (tcp ? sk->state != BPF_TCP_SYN_SENT : sk->protocol != IPPROTO_UDP)
		return SENT;
	info = bpf_sk_storage_get(&sock_info, sk, NULL, 0);
	/* a connection begun while nothing decided connections stays in */
	if (tcp && (!info || !info->connecting))
		return REFUSED;
	if (!info)
		return SENT;
	if (info->kind == SOCK_NETNS_OTHER)
		return SENT;
	if (tcp && !inside)
		return info->hijacked ? REFUSED : SENT;
	if (parse(skb, 0, &p) != PKT_WHOLE) {
		count(STAT_MALFORMED);
		return REFUSED;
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
			return note_query(skb, &p, &p.key.daddr, &asker) ?
				       SENT :
				       LOST;
		}
		return REFUSED;
	}
	if (inside && cfg.relay_port && to.port == bpf_htons(cfg.relay_port))
		return REFUSED;
	if (tcp)
		return SENT;

	now = seconds();
	entry = flow_find(&host_flows, &p.key);
	if (entry && entry->kind == FLOW_INBOUND && !flow_idle(entry, now)) {
		noted_change(&entry->noted, now, 0);
		return SENT;
	}
	/* a flow is noted only for what leaves this host */
	if ((inside || !entry) && addr_is_local(&p.key.daddr))
		return SENT;
	out = datagram_out(skb, info, &p, entry, now);
	if (out == OUT_LOST)
		return LOST;
	if (!proxy(out))
		return out == OUT_REJECT ? REFUSED : SENT;
	if (!bpf_map_lookup_elem(&uplinks, &ifindex)) {
		count(STAT_NO_RULE);
		return REFUSED;
	}
	skb->mark = cfg.mark_tproxy;
	return SENT;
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
	struct flow_event *event;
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
		event = noted == FLOW_BEGUN &&
					p.key.dport !=
						bpf_htons(cfg.relay_port) &&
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
	__u32 ifindex = skb->ifindex, *framing;
	struct ethhdr eth = {};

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
	eth.h_proto = skb->protocol;
	if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0))
		return TCX_DROP;
	return bpf_redirect(LOOPBACK_IFINDEX, BPF_F_INGRESS);
}

char LICENSE[] SEC("license") = "GPL";
