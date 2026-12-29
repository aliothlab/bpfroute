// SPDX-License-Identifier: GPL-2.0-or-later
/* The sockets of this host: who made them, where connect() and sendmsg() go,
 * and what a process is told of the addresses that were changed.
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
#include "policy.h"
#include "publish.h"
#include "report.h"
#include "takeover.h"

SEC("cgroup/sock_create")
int sock_create(struct bpf_sock *sk)
{
	struct sock_info *info;

	if ((sk->family != AF_INET && sk->family != AF_INET6) ||
	    (sk->type != SOCK_STREAM && sk->type != SOCK_DGRAM))
		return 1;
	info = bpf_sk_storage_get(&sock_info, sk, NULL,
				  BPF_SK_STORAGE_GET_F_CREATE);
	if (!info) {
		count(STAT_NO_STORAGE);
		return 0;
	}
	set_identity(info, bpf_get_netns_cookie(sk));
	return 1;
}

/* A device by its number, see abi.h. */
static __always_inline __u64 device_number(const struct origin *origin)
{
	__u64 number = 0;

	__builtin_memcpy(&number, origin->mac, sizeof(origin->mac));
	if (number)
		return number;
	if (!origin->addr[0] && !origin->addr[1])
		return DEVICE_V4 | bpf_ntohl(origin->addr[3]);
	return (__u64)bpf_ntohl(origin->addr[0]) << 32 |
	       bpf_ntohl(origin->addr[1]);
}

static __always_inline int fail_with(int err)
{
	bpf_set_retval(err);
	return 0;
}

/* One of this host whose first connection is not begun. */
static __always_inline struct sock_info *unused_sock(struct bpf_sock *sk)
{
	struct sock_info *info = bpf_sk_storage_get(&sock_info, sk, NULL, 0);

	if (!info || info->kind != SOCK_NETNS_SELF ||
	    (sk->protocol == IPPROTO_TCP && info->connecting))
		return NULL;
	return info;
}

/* A server says of which device the traffic of its socket is. From then on the
 * socket is judged as that device, and not as the server.
 */
static __always_inline int take_origin(struct bpf_sockopt *ctx)
{
	struct origin *origin = ctx->optval;
	struct sock_info *info;

	if (ctx->optlen != sizeof(*origin) ||
	    (void *)(origin + 1) > ctx->optval_end ||
	    !bpf_map_lookup_elem(&by_inbound, origin->inbound))
		return -EINVAL;
	info = unused_sock(ctx->sk);
	if (!info)
		return -EINVAL;
	__builtin_memset(&info->program, 0, sizeof(info->program));
	info->origin = *origin;
	info->device = 1;
	info->process = device_number(&info->origin);
	info->bits = identity_bits(info);
	info->config = cfg.id;
	return 0;
}

/* The place of an outbound of type direct with this name, OUT_MAX if there is
 * none.
 */
static __always_inline __u32 direct_place(const char *name)
{
	__u64 want[OUT_NAME / sizeof(__u64)], *has;
	__u32 i, n;

	__builtin_memcpy(want, name, sizeof(want));
	for (i = 0; want[0] && i < OUT_MAX; i++) {
		n = i;
		has = bpf_map_lookup_elem(&outbound_names, &n);
		if (has && has[0] == want[0] && has[1] == want[1] &&
		    has[2] == want[2] && has[3] == want[3])
			return proxy(i) ? OUT_MAX : i;
	}
	return OUT_MAX;
}

/* A client asks a resolver for where its server is, and that goes neither
 * through the client itself nor to the relay.
 */
static __always_inline int take_outbound(struct bpf_sockopt *ctx)
{
	char *name = ctx->optval;
	struct sock_info *info;
	__u32 out;

	if (ctx->optlen != OUT_NAME ||
	    (void *)(name + OUT_NAME) > ctx->optval_end)
		return -EINVAL;
	info = unused_sock(ctx->sk);
	out = direct_place(name);
	if (!info || out >= OUT_MAX)
		return -EINVAL;
	info->forced = out + 1;
	return 0;
}

/* The kernel holds the lock of the socket: kernel/bpf/cgroup.c,
 * __cgroup_bpf_run_filter_setsockopt().
 */
SEC("cgroup/setsockopt")
int take_option(struct bpf_sockopt *ctx)
{
	__u32 uid = bpf_get_current_uid_gid();
	int err = -ENOPROTOOPT;

	if (ctx->level != SOL_BPFROUTE)
		return 1;
	if (!ctx->sk)
		return fail_with(err);
	if (ctx->optname == BPFROUTE_ORIGIN)
		err = uid && uid == cfg.server_uid ? take_origin(ctx) : -EPERM;
	else if (ctx->optname == BPFROUTE_OUTBOUND)
		err = uid && uid == cfg.client_uid ? take_outbound(ctx) :
						     -EPERM;
	if (err)
		return fail_with(err);
	/* the kernel itself knows nothing of it */
	ctx->optlen = -1;
	return 1;
}

static __always_inline int refuse(void)
{
	bpf_set_retval(-ECONNREFUSED);
	return 0;
}

static __always_inline bool listening(__u8 out)
{
	__u32 idx = out * 2;
	struct bpf_sock *sk = bpf_map_lookup_elem(&proxy_socks, &idx);

	if (!sk)
		return false;
	bpf_sk_release(sk);
	return true;
}

/* the link that the address passed to connect() or sendmsg() is on */
static __always_inline __u32 scope_of(struct bpf_sock_addr *ctx)
{
	struct bpf_sock_addr_kern *kern = (void *)ctx;
	__u64 to;
	__u32 id;

	if (bpf_probe_read_kernel(&to, sizeof(to), &kern->uaddr) ||
	    bpf_probe_read_kernel(&id, sizeof(id),
				  (void *)to + offsetof(struct sockaddr_in6,
							sin6_scope_id)))
		return 0;
	return id;
}

/* A socket bound to a device cannot reach loopback: it gets the device's own
 * address, where the proxy listens as well. So does one that speaks to an
 * address on a link: the kernel holds it to that link.
 */
static __noinline bool to_proxy(struct bpf_sock_addr *ctx, struct endpoint *dst,
				__u16 port)
{
	__u32 ifindex = ctx->sk ? ctx->sk->bound_dev_if : 0;
	bool link = !is_v4(&dst->ip) && link_local(&dst->ip);
	struct dev_addrs dev;

	dst->port = bpf_htons(port);
	if (link && !ifindex)
		ifindex = scope_of(ctx);
	if (!ifindex) {
		set_loopback(&dst->ip);
		return true;
	}
	if (!published(&dev_addrs, &ifindex, &dev))
		return false;
	dst->ip = is_v4(&dst->ip) ? dev.v4 : link ? dev.link : dev.v6;
	return !is_zero(&dst->ip);
}

static __always_inline bool to_proxy_port(const struct endpoint *dst)
{
	__u16 port = bpf_ntohs(dst->port);

	return (cfg.relay_port && port == cfg.relay_port) ||
	       bpf_map_lookup_elem(&proxy_ports, &port);
}

/* What connect() and sendmsg() ask for. The source of a datagram, or zero if
 * anything will do; alone: it may have no other. undecided: datagrams() has to be
 * asked, matched is what it needs.
 */
struct source {
	__u64 matched;
	struct ip ip;
	bool connecting;
	bool alone;
	bool undecided;
};

static __always_inline int net_unreachable(void)
{
	return fail_with(-ENETUNREACH);
}

/* The mark of an outbound takes the place of what the socket has of its own, which
 * it gets back with 0.
 */
static __noinline bool set_mark(struct bpf_sock_addr *ctx,
				struct sock_info *info __arg_nonnull,
				__u32 mark)
{
	struct bpf_sock *sk = ctx->sk;
	__u32 is, own;

	if (!sk)
		return false;
	is = sk->mark;
	own = info->marked && info->marked == is ? info->mark_was : is;
	info->mark_was = own;
	info->marked = mark;
	if (!mark)
		mark = own;
	return mark == is ||
	       !bpf_setsockopt(ctx, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
}

/* The socket goes some other way than by the interface of an outbound. */
static __always_inline bool give_back(struct bpf_sock_addr *ctx,
				      struct sock_info *info)
{
	info->held.there = 0;
	return !info->marked || set_mark(ctx, info, 0);
}

/* sendmsg() took the mark from the socket before it asked: what does not go with
 * that is refused. If nothing else needs the mark, the next one will go.
 */
static __always_inline int other_mark(struct bpf_sock_addr *ctx,
				      struct sock_info *info, bool connected)
{
	if (!connected)
		set_mark(ctx, info, 0);
	return refuse();
}

static __noinline int by_exit(struct bpf_sock_addr *ctx,
			      struct sock_info *info __arg_nonnull, __u8 out,
			      bool v4, struct source *from __arg_nonnull)
{
	struct outbound *o = exit_of(out);
	struct bpf_sock *sk = ctx->sk;
	__u32 i = out;
	struct exit now;
	struct ip at;

	if (!sk || !o || !published(&exits, &i, &now))
		return refuse();
	from->ip = v4 ? now.v4 : now.v6;
	if (!now.ifindex || is_zero(&from->ip)) {
		count(STAT_OIF_DOWN);
		return net_unreachable();
	}
	if (sk->bound_dev_if && sk->bound_dev_if != now.ifindex)
		return net_unreachable();
	if (!from->connecting) {
		if (info->marked && info->marked != o->mark)
			return other_mark(ctx, info,
					  sk->state == BPF_TCP_ESTABLISHED);
		from->alone = true;
		return 1;
	}
	sock_address(sk, &at);
	if (!is_zero(&at) && !(is_v4(&at) && !at.a[3]) &&
	    !same_ip(&at, &from->ip))
		return net_unreachable();
	return set_mark(ctx, info, o->mark) ? 1 : refuse();
}

/* What was decided for a connected socket, for host_egress to go by. */
static __always_inline void hold_decision(struct sock_info *info,
					  const struct endpoint *to,
					  const struct flow *f)
{
	info->held.to = *to;
	info->held.gen = f->gen;
	info->held.rule = f->rule;
	info->held.out = f->out;
	info->held.there = 1;
}

/* Datagrams are decided where they leave, once they have a source. If some
 * outbound leaves by an interface of its own, the source depends on what is
 * decided, so that is done here, and host_egress goes by it.
 */
static __noinline int datagrams(struct bpf_sock_addr *ctx,
				const struct endpoint *dst __arg_nonnull,
				struct source *from __arg_nonnull)
{
	struct flow_key any = {
		.daddr = dst->ip,
		.dport = dst->port,
		.proto = IPPROTO_UDP,
	};
	struct bpf_sock *sk = ctx->sk;
	struct flow nf = { .kind = FLOW_ASKED }, *there;
	bool connecting = from->connecting, connected;
	__u32 now = seconds();
	struct sock_info *info;
	struct outbound *o;

	info = sk ? bpf_sk_storage_get(&sock_info, sk, NULL, 0) : NULL;
	if (!info)
		return refuse();
	connected = sk->state == BPF_TCP_ESTABLISHED;
	any.sport = bpf_htons(sk->src_port);
	nf.noted.source = bpf_get_socket_cookie(ctx);
	there = any.sport ? flow_find(&host_flows, &any) : NULL;
	if (there && !flow_idle(there, now) &&
	    flow_valid(there->out, there->gen) &&
	    (there->kind == FLOW_INBOUND ||
	     there->noted.source == nf.noted.source)) {
		noted_change(&there->noted, now, 0);
		copy_aligned(&nf, there, sizeof(nf), 8);
	} else {
		nf.rule = info->forced ? RULE_MAX : rule_of(from->matched);
		nf.out = info->forced ? info->forced - 1 : out_of(nf.rule);
		nf.gen = gen_of(nf.out);
		if (!connecting &&
		    flow_write(&host_flows, &any, &nf, now, there) == FLOW_LOST)
			return refuse();
	}
	o = exit_of(nf.out);
	/* the kernel would leave the socket the source that it has */
	if (connecting && connected && info->marked != (o ? o->mark : 0))
		return refuse();
	if (connecting && nf.kind == FLOW_ASKED)
		hold_decision(info, dst, &nf);
	if (o && (connecting || nf.kind == FLOW_ASKED))
		return by_exit(ctx, info, nf.out, is_v4(&dst->ip), from);
	from->ip = nf.to.ip;
	if (!info->marked)
		return 1;
	if (!connecting)
		return other_mark(ctx, info, connected);
	return set_mark(ctx, info, 0) ? 1 : refuse();
}

static __always_inline void tell_connection(struct bpf_sock_addr *ctx,
					    struct sock_info *info,
					    const struct endpoint *dst,
					    __u32 rule, __u8 out)
{
	struct flow_event *event = event_reserve(EVENT_HOST);

	if (!event)
		return;
	event_set_sock(event, info, info->bits);
	event->cookie = bpf_get_socket_cookie(ctx);
	event->pid = bpf_get_current_pid_tgid() >> 32;
	event->key.daddr = dst->ip;
	event->key.dport = dst->port;
	event->key.proto = IPPROTO_TCP;
	event->rule = rule;
	event->out = out;
	event_submit(event);
}

/* What a device has sent through an inbound to an address of this host stays
 * inside, where no firewall can tell it from what a program here has sent. It is
 * judged as if it left, and arrives if it would go out directly.
 */
static __noinline int device_to_here(struct bpf_sock_addr *ctx,
				     struct sock_info *info __arg_nonnull,
				     const struct endpoint *dst __arg_nonnull,
				     __u64 matched)
{
	__u32 rule = rule_of(matched);
	__u8 out = out_of(rule);

	if (out < OUT_MAX && !proxy(out) && !exit_of(out))
		return 1;
	if (ctx->protocol == IPPROTO_TCP)
		tell_connection(ctx, info, dst, rule, OUT_REJECT);
	return refuse();
}

static __always_inline struct sock_info *info_create(struct bpf_sock *sk)
{
	struct sock_info *info = bpf_sk_storage_get(
		&sock_info, sk, NULL, BPF_SK_STORAGE_GET_F_CREATE);

	if (!info)
		count(STAT_NO_STORAGE);
	return info;
}

/* What is known of the socket, and whose it is; NULL when there is no room. */
static __always_inline struct sock_info *asking(struct bpf_sock_addr *ctx,
						struct bpf_sock *sk, bool tcp)
{
	struct sock_info *info = info_create(sk);

	if (!info)
		return NULL;
	if (info->kind == SOCK_UNSET) {
		set_identity(info, bpf_get_netns_cookie(ctx));
		info->subflow = tcp;
	} else if (info->kind == SOCK_NETNS_SELF && !info->process) {
		/* older than these programs, and no process had it then: it
		 * is of who uses it first
		 */
		set_program(info, bpf_get_current_task_btf());
		info->bits = identity_bits(info);
	}
	refresh(info);
	return info;
}

/* Connected from an address that is not this host's, a socket would be found
 * before the proxy's for packets on their way to the proxy.
 */
static __always_inline bool may_connect(struct sock_info *info,
					struct bpf_sock *sk)
{
	if (!is_proxy(info->uid) && !sock_bound_here(sk))
		return false;
	info->redirected = 0;
	info->relayed = 0;
	info->out = OUT_LOCAL;
	return true;
}

/* The query goes to the relay instead. */
static __always_inline int hijack(struct bpf_sock_addr *ctx,
				  struct sock_info *info, struct endpoint *dst,
				  bool connecting)
{
	struct endpoint via = *dst;

	if (!to_proxy(ctx, &via, cfg.relay_port)) {
		count(STAT_QUERY_DROPPED);
		return refuse();
	}
	if (connecting && !give_back(ctx, info))
		return refuse();
	info->asked = *dst;
	info->relay = via;
	info->hijacked = 1;
	if (connecting) {
		info->peer = *dst;
		info->relayed = 1;
	}
	*dst = via;
	return 1;
}

/* A connection is decided here, and goes to the proxy if that is its way. */
static __always_inline int connection(struct bpf_sock_addr *ctx,
				      struct sock_info *info,
				      struct endpoint *dst, struct source *from)
{
	__u32 rule = info->forced ? RULE_MAX : rule_of(from->matched);
	__u8 out = info->forced ? info->forced - 1 : out_of(rule);
	struct endpoint via = *dst;
	struct outbound *o;

	info->out = out;
	tell_connection(ctx, info, dst, rule, out);
	o = exit_of(out);
	if (o) {
		info->held.gen = o->gen;
		info->held.out = out;
		info->held.there = 1;
		return by_exit(ctx, info, out, is_v4(&dst->ip), from);
	}
	if (!give_back(ctx, info))
		return refuse();
	o = proxy(out);
	if (!o)
		return out < OUT_MAX ? 1 : refuse();
	if (!listening(out) || !to_proxy(ctx, &via, o->port)) {
		count(STAT_NO_PROXY);
		return refuse();
	}
	info->peer = *dst;
	info->redirected = 1;
	*dst = via;
	return 1;
}

static __noinline int outgoing(struct bpf_sock_addr *ctx, struct endpoint *dst,
			       struct source *from __arg_nonnull)
{
	bool tcp = ctx->protocol == IPPROTO_TCP, here;
	bool connecting = from->connecting;
	struct bpf_sock *sk = ctx->sk;
	struct sock_info *info;

	if (!sk || (!tcp && ctx->protocol != IPPROTO_UDP))
		return 1;
	/* sendmsg() on a connected socket: connect() has been judged */
	if (!connecting && !dst->port)
		return 1;
	info = asking(ctx, sk, tcp);
	if (!info)
		return refuse();
	if (connecting)
		info->connecting = 1;
	if (info->kind == SOCK_NETNS_OTHER)
		return 1;
	if (connecting && !may_connect(info, sk))
		return refuse();

	/* an IPv6 socket that is connected to an IPv4 address is asked for with
	 * every datagram again: net/ipv6/udp.c, udpv6_sendmsg()
	 */
	if (!connecting && info->relayed && same_addr(dst, &info->relay)) {
		info->asked = info->peer;
		return 1;
	}
	here = addr_is_local(&dst->ip);
	if (here && to_proxy_port(dst))
		return refuse();
	if (here && connecting && !give_back(ctx, info))
		return refuse();
	from->matched = info->bits | dst_bits(&dst->ip, dst->port,
					      ctx->protocol, info->process,
					      asking_program(info));
	if (!info->forced && hijacks(from->matched))
		return hijack(ctx, info, dst, connecting);
	if (tcp)
		info->hijacked = 0;
	if (here && info->device && !loopback(&dst->ip))
		return device_to_here(ctx, info, dst, from->matched);
	if (here)
		return 1;
	if (tcp)
		return connection(ctx, info, dst, from);
	from->undecided = cfg.exits;
	return 1;
}

static __always_inline void get4(struct bpf_sock_addr *ctx, struct endpoint *a)
{
	map4(&a->ip, (__force __be32)ctx->user_ip4);
	a->port = (__force __be16)ctx->user_port;
	a->pad = 0;
}

static __always_inline void get6(struct bpf_sock_addr *ctx, struct endpoint *a)
{
	ctx_load_ip6(a->ip.a, ctx->user_ip6);
	a->port = (__force __be16)ctx->user_port;
	a->pad = 0;
}

static __always_inline void put4(struct bpf_sock_addr *ctx,
				 const struct endpoint *a)
{
	ctx->user_ip4 = (__force __u32)a->ip.a[3];
	ctx->user_port = (__force __u16)a->port;
}

static __always_inline void put6(struct bpf_sock_addr *ctx,
				 const struct endpoint *a)
{
	ctx_store_ip6(ctx->user_ip6, a->ip.a);
	ctx->user_port = (__force __u16)a->port;
}

/* The address of this host that the peer spoke to, if it is known. */
static __always_inline bool answers_from(struct bpf_sock_addr *ctx,
					 const struct endpoint *peer,
					 struct ip *from)
{
	struct udp_local_key key = {
		.peer = peer->ip,
		.peer_port = peer->port,
	};
	struct bpf_sock *sk = ctx->sk;
	struct udp_local_addr *at;

	if (!sk || ctx->protocol != IPPROTO_UDP ||
	    bpf_get_netns_cookie(ctx) != cfg.netns)
		return false;
	key.port = bpf_htons(sk->src_port);
	at = noted_find(&udp_local_addrs, &key);
	if (!at || noted_idle(&at->noted, seconds(), UDP_IDLE))
		return false;
	noted_change(&at->noted, seconds(), 0);
	*from = at->ip;
	return bpf_map_lookup_elem(&local_addrs, from);
}

static __always_inline int outgoing4(struct bpf_sock_addr *ctx,
				     struct source *from)
{
	struct endpoint dst;

	get4(ctx, &dst);
	if (!outgoing(ctx, &dst, from) ||
	    (from->undecided && !datagrams(ctx, &dst, from)))
		return 0;
	put4(ctx, &dst);
	return 1;
}

static __always_inline int outgoing6(struct bpf_sock_addr *ctx,
				     struct source *from)
{
	struct endpoint dst;

	get6(ctx, &dst);
	if (!outgoing(ctx, &dst, from) ||
	    (from->undecided && !datagrams(ctx, &dst, from)))
		return 0;
	put6(ctx, &dst);
	return 1;
}

SEC("cgroup/connect4")
int connect4(struct bpf_sock_addr *ctx)
{
	struct source from = { .connecting = true };

	return outgoing4(ctx, &from);
}

SEC("cgroup/connect6")
int connect6(struct bpf_sock_addr *ctx)
{
	struct source from = { .connecting = true };

	return outgoing6(ctx, &from);
}

/* connect() took the loopback address as the source of a socket whose queries
 * go to the relay. Nothing leaves this host from there.
 */
static __always_inline bool stuck_on_loopback(struct bpf_sock_addr *ctx,
					      const struct ip *from,
					      const struct endpoint *to)
{
	struct sock_info *info =
		bpf_sk_storage_get(&sock_info, ctx->sk, NULL, 0);

	return info && info->relayed && to->port && loopback(from) &&
	       !loopback(&to->ip);
}

SEC("cgroup/sendmsg4")
int sendmsg4(struct bpf_sock_addr *ctx)
{
	struct source chosen = {};
	struct endpoint to;
	struct ip from;

	if (!outgoing4(ctx, &chosen))
		return 0;
	get4(ctx, &to);
	if (ctx->msg_src_ip4) {
		map4(&from, (__force __be32)ctx->msg_src_ip4);
		if (chosen.alone && !same_ip(&from, &chosen.ip))
			return net_unreachable();
		if (stuck_on_loopback(ctx, &from, &to))
			ctx->msg_src_ip4 = 0;
		return 1;
	}
	if (!is_zero(&chosen.ip)) {
		ctx->msg_src_ip4 = (__force __u32)chosen.ip.a[3];
		return 1;
	}
	if (answers_from(ctx, &to, &from) && is_v4(&from))
		ctx->msg_src_ip4 = (__force __u32)from.a[3];
	return 1;
}

SEC("cgroup/sendmsg6")
int sendmsg6(struct bpf_sock_addr *ctx)
{
	struct source chosen = {};
	struct endpoint to;
	struct ip from;

	if (!outgoing6(ctx, &chosen))
		return 0;
	get6(ctx, &to);
	ctx_load_ip6(from.a, ctx->msg_src_ip6);
	if (!is_zero(&from)) {
		if (chosen.alone && !same_ip(&from, &chosen.ip))
			return net_unreachable();
		if (!stuck_on_loopback(ctx, &from, &to))
			return 1;
		__builtin_memset(&from, 0, sizeof(from));
	} else if (!is_zero(&chosen.ip)) {
		from = chosen.ip;
	} else {
		if (!answers_from(ctx, &to, &from) || is_v4(&from))
			return 1;
	}
	ctx_store_ip6(ctx->msg_src_ip6, from.a);
	return 1;
}

static __always_inline const struct endpoint *
answered(struct bpf_sock_addr *ctx, const struct endpoint *from)
{
	struct sock_info *info =
		ctx->sk ? bpf_sk_storage_get(&sock_info, ctx->sk, NULL, 0) :
			  NULL;

	return info && info->hijacked && same_addr(from, &info->relay) ?
		       &info->asked :
		       NULL;
}

SEC("cgroup/recvmsg4")
int recvmsg4(struct bpf_sock_addr *ctx)
{
	const struct endpoint *asked;
	struct endpoint from;

	get4(ctx, &from);
	asked = answered(ctx, &from);
	if (asked)
		put4(ctx, asked);
	return 1;
}

SEC("cgroup/recvmsg6")
int recvmsg6(struct bpf_sock_addr *ctx)
{
	const struct endpoint *asked;
	struct endpoint from;

	get6(ctx, &from);
	asked = answered(ctx, &from);
	if (asked)
		put6(ctx, asked);
	return 1;
}

/* An MPTCP socket never comes to connect(): its first subflow does, a socket
 * of the kernel's with the same addresses.
 */
static __always_inline bool connected_to(struct bpf_sock_addr *ctx,
					 const struct endpoint *peer,
					 struct endpoint *to)
{
	struct redirect_key key = {};
	struct bpf_sock *sk = ctx->sk;
	struct sock_info *info;
	struct redirect *r;

	if (!sk)
		return false;
	if (sk->protocol != IPPROTO_MPTCP) {
		info = bpf_sk_storage_get(&sock_info, sk, NULL, 0);
		if (!info || (!info->redirected && !info->relayed))
			return false;
		*to = info->peer;
		return true;
	}
	if (bpf_get_netns_cookie(ctx) != cfg.netns)
		return false;
	ctx_load_ip6(key.ip.a, sk->src_ip6);
	if (is_v4(&peer->ip))
		map4(&key.ip, (__force __be32)sk->src_ip4);
	key.port = bpf_htons(sk->src_port);
	key.proxy_port = bpf_ntohs(peer->port);
	r = bpf_map_lookup_elem(&tcp_redirects, &key);
	if (!r || !addr_is_local(&peer->ip))
		return false;
	*to = r->to;
	return true;
}

SEC("cgroup/getpeername4")
int getpeername4(struct bpf_sock_addr *ctx)
{
	struct endpoint peer, to;

	get4(ctx, &peer);
	if (connected_to(ctx, &peer, &to))
		put4(ctx, &to);
	return 1;
}

SEC("cgroup/getpeername6")
int getpeername6(struct bpf_sock_addr *ctx)
{
	struct endpoint peer, to;

	get6(ctx, &peer);
	if (connected_to(ctx, &peer, &to))
		put6(ctx, &to);
	return 1;
}

/* The proxy asks for the local address of a connection it accepted, to learn
 * where the client was going: that is kept on the client's socket. A client
 * bound to a device is not found by a socket lookup, only in the table.
 */
static __always_inline bool wanted_by_client(struct bpf_sock_addr *ctx,
					     struct endpoint *to)
{
	struct bpf_sock *sk = ctx->sk, *client;
	struct bpf_sock_tuple t = {};
	struct redirect_key key = {};
	struct sock_info *info;
	struct redirect *known;
	bool found = false;
	__u16 port;
	__u32 len;

	if (!sk || sk->protocol != IPPROTO_TCP)
		return false;
	port = sk->src_port;
	if (!bpf_map_lookup_elem(&proxy_ports, &port) ||
	    !is_proxy(bpf_get_current_uid_gid()) ||
	    bpf_get_netns_cookie(ctx) != cfg.netns)
		return false;
	ctx_load_ip6(t.ipv6.daddr, sk->dst_ip6);
	copy6(&key.ip, t.ipv6.daddr);
	ctx_load_ip6(t.ipv6.saddr, sk->src_ip6);
	t.ipv6.sport = bpf_htons(port);
	t.ipv6.dport = sk->dst_port;
	len = sizeof(t.ipv6);
	if (sk->family == AF_INET || is_v4(&key.ip)) {
		map4(&key.ip, (__force __be32)sk->dst_ip4);
		t.ipv4.saddr = (__force __be32)sk->src_ip4;
		t.ipv4.daddr = (__force __be32)sk->dst_ip4;
		t.ipv4.sport = bpf_htons(port);
		t.ipv4.dport = sk->dst_port;
		len = sizeof(t.ipv4);
	}
	key.port = sk->dst_port;
	key.proxy_port = port;

	client = bpf_sk_lookup_tcp(ctx, &t, len, BPF_F_CURRENT_NETNS, 0);
	if (client) {
		info = bpf_sk_storage_get(&sock_info, client, NULL, 0);
		if (info && info->redirected &&
		    client->dst_port == bpf_htons(port)) {
			*to = info->peer;
			found = true;
		}
		bpf_sk_release(client);
		return found;
	}
	known = bpf_map_lookup_elem(&tcp_redirects, &key);
	if (!known || !flow_valid(known->out, known->gen))
		return false;
	*to = known->to;
	return true;
}

SEC("cgroup/getsockname4")
int getsockname4(struct bpf_sock_addr *ctx)
{
	struct endpoint to;

	if (wanted_by_client(ctx, &to))
		put4(ctx, &to);
	return 1;
}

SEC("cgroup/getsockname6")
int getsockname6(struct bpf_sock_addr *ctx)
{
	struct endpoint to;

	if (wanted_by_client(ctx, &to))
		put6(ctx, &to);
	return 1;
}

static __always_inline void local_of(struct ip *ip, struct bpf_sock_ops *ops)
{
	__be32 v4 = (__force __be32)ops->local_ip4;

	ctx_load_ip6(ip->a, ops->local_ip6);
	if (ops->family == AF_INET)
		map4(ip, v4);
}

/* no process closes a subflow of MPTCP */
static __always_inline void end_with_state(struct bpf_sock_ops *ops,
					   const struct sock_info *info)
{
	if (info->subflow && info->watched)
		bpf_sock_ops_cb_flags_set(ops, BPF_SOCK_OPS_STATE_CB_FLAG);
}

/* What listens for an MPTCP socket is one that the kernel made: of who calls
 * listen().
 */
static __always_inline struct sock_info *
subflow_listens(struct bpf_sock_ops *ops, struct bpf_sock *sk)
{
	struct sock_info *info = info_create(sk);

	if (!info)
		return NULL;
	set_identity(info, bpf_get_netns_cookie(ops));
	info->subflow = 1;
	return info;
}

static __always_inline void redirect_key(struct bpf_sock_ops *ops,
					 struct redirect_key *key)
{
	__be32 v4 = (__force __be32)ops->local_ip4;

	ctx_load_ip6(key->ip.a, ops->local_ip6);
	if (ops->family == AF_INET ||
	    (!ops->remote_ip6[0] && !ops->remote_ip6[1] &&
	     (__force __be32)ops->remote_ip6[2] == MAPPED))
		map4(&key->ip, v4);
	key->port = bpf_htons(ops->local_port);
	key->proxy_port = bpf_ntohl((__force __be32)ops->remote_port);
}

/* A connection that goes to a proxy or to the relay instead. */
static __noinline int note_redirect(struct bpf_sock_ops *ops,
				    const struct sock_info *info)
{
	struct redirect_key key = {};
	struct redirect client = {
		.to = info->peer,
		.out = info->out,
		.gen = gen_of(info->out),
	};

	redirect_key(ops, &key);
	noted_add(&tcp_redirects, &key, &client);
	return 0;
}

/* The interface that a connection came in on. The kernel has it with the route
 * back, from before the connection is established:
 * net/ipv4/tcp_ipv4.c, tcp_v4_syn_recv_sock(), inet_sk_rx_dst_set(). It is 0 if
 * that route was gone by then.
 */
static __always_inline __u32 came_in_on(struct bpf_sock *sk)
{
	struct tcp_sock *tp = bpf_skc_to_tcp_sock(sk);

	return tp ? tp->inet_conn.icsk_inet.sk.sk_rx_dst_ifindex : 0;
}

static __always_inline void on_listen(struct bpf_sock_ops *ops,
				      struct bpf_sock *sk)
{
	struct sock_info *info = bpf_sk_storage_get(&sock_info, sk, NULL, 0);
	__u16 port = ops->local_port;
	struct flow_event *event;
	__u32 idx;
	__u8 out;

	if (!info && bpf_skc_to_mptcp_sock(sk))
		info = subflow_listens(ops, sk);
	if (!info || info->kind != SOCK_NETNS_SELF)
		return;
	event = event_reserve(EVENT_LISTEN);
	if (event) {
		event_set_sock(event, info, identity_bits(info));
		event->cookie = bpf_get_socket_cookie(ops);
		local_of(&event->key.daddr, ops);
		event->key.dport = bpf_htons(port);
		event_submit(event);
		end_with_state(ops, info);
	}
	if (info->subflow || !sock_bound_here(sk) ||
	    !proxy_on(port, info->uid, &out))
		return;
	idx = out * 2;
	if (bpf_sock_map_update(ops, &proxy_socks, &idx, BPF_ANY))
		count(STAT_INSERT_FAILED);
}

/* A connection from outside, which the monitor is told of. */
static __always_inline void tell_accepted(struct bpf_sock_ops *ops,
					  struct bpf_sock *sk,
					  struct flow_key *peer)
{
	/* what this host sends to itself is not told */
	__u32 ifindex = came_in_on(sk);
	struct flow_event *event;
	struct sock_info *info;

	if (!bpf_map_lookup_elem(&local_addrs, &peer->daddr) ||
	    ifindex == LOOPBACK_IFINDEX)
		return;
	info = info_create(sk);
	event = info ? event_reserve(EVENT_INBOUND) : NULL;
	if (!event)
		return;
	info->watched = 1;
	end_with_state(ops, info);
	peer->sport = bpf_htons(bpf_ntohl((__force __be32)ops->remote_port));
	peer->dport = bpf_htons(ops->local_port);
	peer->proto = IPPROTO_TCP;
	event->cookie = bpf_get_socket_cookie(ops);
	event->key = *peer;
	event_set_interface(event, ifindex);
	event_submit(event);
}

static __always_inline void on_accepted(struct bpf_sock_ops *ops,
					struct bpf_sock *sk)
{
	__u16 port = ops->local_port;
	struct flow_key peer = {};
	struct sock_info *info;

	if (port == cfg.relay_port) {
		info = info_create(sk);
		if (info)
			info->isn = ops->rcv_nxt - 1;
		return;
	}
	local_of(&peer.daddr, ops);
	if (bpf_get_netns_cookie(ops) == cfg.netns &&
	    (!bound_here(&peer.daddr) ||
	     bpf_map_lookup_elem(&proxy_ports, &port))) {
		info = info_create(sk);
		if (info)
			info->remote = 1;
		return;
	}
	if (!cfg.monitor)
		return;
	ctx_load_ip6(peer.saddr.a, ops->remote_ip6);
	if (ops->family == AF_INET)
		map4(&peer.saddr, (__force __be32)ops->remote_ip4);
	tell_accepted(ops, sk, &peer);
}

static __always_inline void on_connect(struct bpf_sock_ops *ops,
				       struct bpf_sock *sk)
{
	struct sock_info *info = bpf_sk_storage_get(&sock_info, sk, NULL, 0);

	if (!info)
		return;
	end_with_state(ops, info);
	if (!info->redirected && !info->relayed)
		return;
	bpf_sock_ops_cb_flags_set(ops, BPF_SOCK_OPS_STATE_CB_FLAG);
	note_redirect(ops, info);
}

static __always_inline void on_closed(struct bpf_sock_ops *ops,
				      struct bpf_sock *sk)
{
	struct redirect_key key = {};
	struct flow_event *event;
	struct sock_info *info;

	/* before anybody else can have the port */
	redirect_key(ops, &key);
	bpf_map_delete_elem(&tcp_redirects, &key);
	/* no process closes a subflow of MPTCP */
	info = bpf_sk_storage_get(&sock_info, sk, NULL, 0);
	if (!info || !info->subflow || !info->watched)
		return;
	event = event_reserve(EVENT_CLOSED);
	if (!event)
		return;
	event->cookie = bpf_get_socket_cookie(ops);
	event_submit(event);
}

SEC("sockops")
int tcp_sockops(struct bpf_sock_ops *ops)
{
	struct bpf_sock *sk = ops->sk;

	if (!sk)
		return 1;
	switch (ops->op) {
	case BPF_SOCK_OPS_TCP_LISTEN_CB:
		on_listen(ops, sk);
		break;
	case BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB:
		on_accepted(ops, sk);
		break;
	case BPF_SOCK_OPS_TCP_CONNECT_CB:
		on_connect(ops, sk);
		break;
	case BPF_SOCK_OPS_STATE_CB:
		if (ops->args[1] == BPF_TCP_CLOSE)
			on_closed(ops, sk);
		break;
	default:
		break;
	}
	return 1;
}

/* Nobody but root takes the relay's port on an address of this host, and nobody
 * but the servers an inbound's, whether they are there or not: they share it with
 * the proxies' sockets that answer from a remote address with a port of that
 * number.
 *
 * A UDP socket that is being connected takes no address that is not this
 * host's: connect looks at the address before it takes the socket's lock for
 * good. A UDP socket bound to an outbound's port: user space has it
 * registered.
 */
static __always_inline int check_bound(struct bpf_sock *sk, bool v6)
{
	struct sock_info *info = bpf_sk_storage_get(&sock_info, sk, NULL, 0);
	__u32 uid = bpf_get_current_uid_gid();
	__u16 port = sk->src_port;
	struct ip ip;
	__u32 event;
	__u8 out;

	if (bpf_get_netns_cookie(sk) != cfg.netns)
		return 1;
	if (v6)
		ctx_load_ip6(ip.a, sk->src_ip6);
	else
		map4(&ip, (__force __be32)sk->src_ip4);
	if (uid && cfg.relay_port && port == cfg.relay_port && bound_here(&ip))
		return 0;
	if (cfg.server_uid && uid != cfg.server_uid &&
	    bpf_map_lookup_elem(&server_ports, &port) && bound_here(&ip))
		return 0;
	if (!info || info->kind != SOCK_NETNS_SELF || sk->type != SOCK_DGRAM)
		return 1;
	info->remote = !bound_here(&ip);
	if (info->remote)
		return !info->connecting || is_proxy(info->uid);
	if (!proxy_on(port, info->uid, &out))
		return 1;
	event = WAKE_BIND;
	if (bpf_ringbuf_output(&wakeups, &event, sizeof(event), 0))
		count(STAT_BIND_LOST);
	return 1;
}

SEC("cgroup/post_bind4")
int post_bind4(struct bpf_sock *sk)
{
	return check_bound(sk, false);
}

SEC("cgroup/post_bind6")
int post_bind6(struct bpf_sock *sk)
{
	return check_bound(sk, true);
}

SEC("cgroup/sock_release")
int sock_release(struct bpf_sock *sk)
{
	struct sock_info *info = bpf_sk_storage_get(&sock_info, sk, NULL, 0);
	struct flow_event *event;

	if (!info || !info->watched)
		return 1;
	event = event_reserve(EVENT_CLOSED);
	if (event) {
		event->cookie = bpf_get_socket_cookie(sk);
		event_submit(event);
	}
	return 1;
}

char LICENSE[] SEC("license") = "GPL";
