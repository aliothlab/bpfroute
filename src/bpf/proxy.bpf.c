// SPDX-License-Identifier: GPL-2.0-only
/* The proxies' sockets: finding them, and handing them what the rules send to
 * a proxy.
 */
#include "identity.h"
#include "events.h"
#include "flow.h"

#define TCP_LISTEN 10

static __always_inline void register_proxy(struct sock_common *skc, __u32 uid,
					   bool udp)
{
	__u16 port = skc->skc_num;
	struct ip ip;
	__u32 idx;
	__u8 out;

	if (skc->skc_family == AF_INET)
		map4(&ip, skc->skc_rcv_saddr);
	else
		__builtin_memcpy(&ip, &skc->skc_v6_rcv_saddr, sizeof(ip));
	if (!bound_here(&ip) || !proxy_on(port, uid, &out))
		return;
	idx = out * 2 + udp;
	if (bpf_map_update_elem(&proxy_socks, &idx, skc, BPF_ANY))
		count(STAT_INSERT_FAILED);
}

/* Sockets older than these programs get their identity, and the proxy's UDP
 * sockets are registered: nothing in the kernel may do that when they bind.
 */
SEC("iter/udp")
int udp_sockets(struct bpf_iter__udp *ctx)
{
	struct udp_sock *udp = ctx->udp_sk;
	const struct cred *cred;
	struct sock_info *info;
	struct socket *sock;
	struct file *file;
	struct sock *sk;
	__u16 family;

	if (!udp)
		return 0;
	sk = &udp->inet.sk;
	family = sk->__sk_common.skc_family;
	if (family != AF_INET && family != AF_INET6)
		return 0;
	register_proxy(&sk->__sk_common, ctx->uid, true);
	if (bpf_sk_storage_get(&sock_info, sk, NULL, 0))
		return 0;
	sock = sk->sk_socket;
	file = sock ? sock->file : NULL;
	cred = file ? file->f_cred : NULL;
	if (!cred)
		return 0;
	info = bpf_sk_storage_get(&sock_info, sk, NULL,
				  BPF_SK_STORAGE_GET_F_CREATE);
	if (!info) {
		count(STAT_NO_STORAGE);
		return 0;
	}
	info->uid = cred->fsuid.val;
	info->gid = cred->fsgid.val;
	info->kind = SOCK_NETNS_SELF;
	info->config = cfg.id;
	info->bits = identity_bits(info);
	return 0;
}

/* The proxy's listeners that were there before these programs. */
SEC("iter/tcp")
int tcp_listeners(struct bpf_iter__tcp *ctx)
{
	struct sock_common *skc = ctx->sk_common;

	struct sock_info *info;
	struct flow_event *event;

	if (!skc || skc->skc_state != TCP_LISTEN ||
	    (skc->skc_family != AF_INET && skc->skc_family != AF_INET6))
		return 0;
	register_proxy(skc, ctx->uid, false);
	info = bpf_sk_storage_get(&sock_info, skc, NULL, 0);
	event = info && info->kind == SOCK_NETNS_SELF ?
			event_reserve(EVENT_LISTEN) :
			NULL;
	if (event) {
		event_set_sock(event, info, identity_bits(info));
		event->cookie = bpf_get_socket_cookie(skc);
		if (skc->skc_family == AF_INET)
			map4(&event->key.daddr, skc->skc_rcv_saddr);
		else
			__builtin_memcpy(&event->key.daddr,
					 &skc->skc_v6_rcv_saddr,
					 sizeof(event->key.daddr));
		event->key.dport = bpf_htons(skc->skc_num);
		event_submit(event);
	}
	return 0;
}

/* Only a socket the proxy user registered gets what is meant for a proxy. */
static __always_inline int to_registered(struct bpf_sk_lookup *ctx, __u8 out)
{
	__u32 idx = out * 2 + (ctx->protocol == IPPROTO_UDP);
	struct bpf_sock *sk = bpf_map_lookup_elem(&proxy_socks, &idx);
	long err = 0;

	if (sk) {
		err = bpf_sk_assign(ctx, sk, 0);
		bpf_sk_release(sk);
	}
	if (!sk || err) {
		count(STAT_NO_PROXY);
		return SK_DROP;
	}
	return SK_PASS;
}

SEC("sk_lookup")
int proxy_sk_lookup(struct bpf_sk_lookup *ctx)
{
	__u32 ifindex = ctx->ingress_ifindex;
	__u16 port = ctx->local_port;
	struct flow_key key = {};
	__be32 remote4, local4;
	struct flow *entry = NULL, f;
	bool lan;
	__u8 *out;

	key.saddr.a[0] = ctx->remote_ip6[0];
	key.saddr.a[1] = ctx->remote_ip6[1];
	key.saddr.a[2] = ctx->remote_ip6[2];
	key.saddr.a[3] = ctx->remote_ip6[3];
	key.daddr.a[0] = ctx->local_ip6[0];
	key.daddr.a[1] = ctx->local_ip6[1];
	key.daddr.a[2] = ctx->local_ip6[2];
	key.daddr.a[3] = ctx->local_ip6[3];
	remote4 = ctx->remote_ip4;
	local4 = ctx->local_ip4;
	if (ctx->family == AF_INET) {
		map4(&key.saddr, remote4);
		map4(&key.daddr, local4);
	}
	key.sport = ctx->remote_port;
	key.dport = bpf_htons(port);
	key.proto = ctx->protocol;

	lan = bpf_map_lookup_elem(&by_iif, &ifindex);
	if (lan) {
		key.ifindex = ifindex;
		entry = flow_lookup(&lan_flows, &key, &f);
	} else if (ifindex == LOOPBACK_IFINDEX) {
		entry = flow_lookup(&host_flows, &key, &f);
	}
	if (entry) {
		if (f.out == OUT_REJECT)
			return SK_DROP;
		if (!proxy(f.out))
			return SK_PASS;
		return to_registered(ctx, f.out);
	}
	if ((lan || ifindex == LOOPBACK_IFINDEX) &&
	    !addr_is_local(&key.daddr)) {
		count(STAT_NO_FLOW);
		return SK_DROP;
	}

	/* host_egress lets nothing else of this host's get here */
	if (cfg.relay_port && port == cfg.relay_port) {
		if (lan && bpf_map_lookup_elem(&dns_nat, &key))
			return SK_PASS;
		return !lan && ifindex == LOOPBACK_IFINDEX ? SK_PASS : SK_DROP;
	}

	out = bpf_map_lookup_elem(&proxy_ports, &port);
	if (lan && out)
		return SK_DROP;
	if (!out)
		return SK_PASS;
	if (ctx->protocol != IPPROTO_TCP ||
	    !bpf_map_lookup_elem(&local_addrs, &key.saddr))
		return SK_DROP;
	return to_registered(ctx, *out);
}

char LICENSE[] SEC("license") = "GPL";
