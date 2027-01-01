// SPDX-License-Identifier: GPL-2.0-or-later
/* Registration of the proxies' sockets, and delivery of flows to them. */
#include "kernel.h"
#include "abi.h"
#include "address.h"
#include "count.h"
#include "flow.h"
#include "identity.h"
#include "maps.h"
#include "policy.h"

static __always_inline void register_proxy(struct sock_common *skc, __u32 uid,
					   bool udp)
{
	__u16 port = skc->skc_num;
	struct ip ip;
	__u32 idx;
	__u8 out;

	local_address(&ip, skc);
	if (!bound_here(&ip) || !proxy_on(port, uid, &out))
		return;
	idx = out * 2 + udp;
	if (bpf_map_update_elem(&proxy_socks, &idx, skc, BPF_ANY))
		count(STAT_INSERT_FAILED);
}

/* Register the UDP sockets of a proxy. This cannot be done by a program at
 * bind(), so the daemon runs the iterator. If socket_owners() did not find an
 * owner, no process holds the socket, and only its user and group are known.
 */
SEC("iter/udp")
int udp_sockets(struct bpf_iter__udp *ctx)
{
	struct udp_sock *udp = ctx->udp_sk;
	struct sock_info info = {};
	const struct cred *cred;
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
	set_owner(&info, cred);
	info.bits = identity_bits(&info);
	if (!bpf_sk_storage_get(&sock_info, sk, &info,
				BPF_SK_STORAGE_GET_F_CREATE))
		count(STAT_NO_STORAGE);
	return 0;
}

/* Register TCP listeners that were created before the programs were loaded. */
SEC("iter/tcp")
int tcp_sockets(struct bpf_iter__tcp *ctx)
{
	struct sock_common *skc = ctx->sk_common;

	if (skc && READ_ONCE(skc->skc_state) == TCP_LISTEN &&
	    (skc->skc_family == AF_INET || skc->skc_family == AF_INET6))
		register_proxy(skc, ctx->uid, false);
	return 0;
}

/* Assign a flow only to a registered socket of the proxy user. */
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

static __always_inline void lookup_key(const struct bpf_sk_lookup *ctx,
				       struct flow_key *key)
{
	__be32 remote4 = (__force __be32)ctx->remote_ip4;
	__be32 local4 = (__force __be32)ctx->local_ip4;

	ctx_load_ip6(key->saddr.a, ctx->remote_ip6);
	ctx_load_ip6(key->daddr.a, ctx->local_ip6);
	if (ctx->family == AF_INET) {
		map4(&key->saddr, remote4);
		map4(&key->daddr, local4);
	}
	key->sport = ctx->remote_port;
	key->dport = bpf_htons(ctx->local_port);
	key->proto = ctx->protocol;
}

/* host_egress already blocks all other local packets to the relay. */
static __always_inline int to_relay(const struct bpf_sk_lookup *ctx,
				    const struct flow_key *key, bool lan)
{
	if (lan && bpf_map_lookup_elem(&dns_nat, key))
		return SK_PASS;
	/* for link-local addresses, ifindex is that of the link rather than lo
	 */
	if (link_local(&key->daddr))
		return bpf_map_lookup_elem(&local_addrs, &key->saddr) ?
			       SK_PASS :
			       SK_DROP;
	return !lan && ctx->ingress_ifindex == LOOPBACK_IFINDEX ? SK_PASS :
								  SK_DROP;
}

/* Flow of this host. Datagrams always arrive on lo. The packets of a connection
 * that is bound to an interface are delivered as if they had arrived there.
 */
static __always_inline struct flow *host_flow(const struct bpf_sk_lookup *ctx,
					      const struct flow_key *key)
{
	if (ctx->protocol != IPPROTO_TCP &&
	    ctx->ingress_ifindex != LOOPBACK_IFINDEX)
		return NULL;
	return flow_lookup(&host_flows, key);
}

SEC("sk_lookup")
int proxy_sk_lookup(struct bpf_sk_lookup *ctx)
{
	__u32 ifindex = ctx->ingress_ifindex;
	__u16 port = ctx->local_port;
	struct flow_key key = {}, back;
	struct flow *entry = NULL;
	bool lan;

	lookup_key(ctx, &key);
	lan = bpf_map_lookup_elem(&by_iif, &ifindex);
	entry = host_flow(ctx, &key);
	if (lan) {
		key.ifindex = ifindex;
		entry = entry ?: flow_lookup(&lan_flows, &key);
	}
	if (entry) {
		if (entry->out == OUT_REJECT)
			return SK_DROP;
		if (!proxy(entry->out))
			return SK_PASS;
		return to_registered(ctx, entry->out);
	}
	if ((lan || ifindex == LOOPBACK_IFINDEX ||
	     bpf_map_lookup_elem(&local_addrs, &key.saddr)) &&
	    !addr_is_local(&key.daddr)) {
		/* NAT that was set up before the flow used a proxy has changed
		 * the source to an address of this host. Other sources are from
		 * lookups by programs, see tells_of_proxy().
		 */
		if (lan && addr_is_local(&key.saddr)) {
			flow_reverse(&back, &key);
			flow_moved(&back);
		}
		count(STAT_NO_FLOW);
		return SK_DROP;
	}

	if (cfg.relay_port && port == cfg.relay_port)
		return to_relay(ctx, &key, lan);

	/* A proxy only accepts flows. */
	return bpf_map_lookup_elem(&proxy_ports, &port) ? SK_DROP : SK_PASS;
}

char LICENSE[] SEC("license") = "GPL";
