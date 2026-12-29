// SPDX-License-Identifier: GPL-2.0-or-later
/* What the daemon and the commands ask of the kernel. These programs are only
 * ever run by hand, with the question in place of a packet.
 */
#include "kernel.h"
#include "abi.h"
#include "address.h"
#include "config.h"
#include "entry.h"
#include "flow.h"
#include "maps.h"
#include "policy.h"

/* `bpfroute route`: the outbound of a connection to a destination from somebody
 * that no condition names, by the code that decides it for packets.
 */
SEC("tc")
int route(struct __sk_buff *skb)
{
	struct route_query query;
	__u8 proto = IPPROTO_TCP;

	if (bpf_skb_load_bytes(skb, 0, &query, sizeof(query)))
		return OUT_REJECT;
	if (query.stun && cfg.stun_bits) {
		query.bits |= cfg.stun_bits;
		proto = IPPROTO_UDP;
	}
	if (addr_is_local(&query.to.ip))
		return OUT_LOCAL;
	return route_of(query.bits |
			to_bits(&query.to.ip, query.to.port, proto));
}

#define EXPIRE(map, type)                                              \
	({                                                             \
		type key;                                              \
		struct noted *n;                                       \
                                                                       \
		_Static_assert(sizeof(key) <= NOTED_KEY, "NOTED_KEY"); \
		__builtin_memcpy(&key, query->key, sizeof(key));       \
		n = bpf_map_lookup_elem(map, &key);                    \
		n ? noted_remove(map, &key, n, query->state) : false;  \
	})

static __noinline bool take_out(struct expire_query *query)
{
	switch (query->table) {
	case NOTED_HOST_FLOWS:
		return EXPIRE(&host_flows, struct flow_key);
	case NOTED_LAN_FLOWS:
		return EXPIRE(&lan_flows, struct flow_key);
	case NOTED_DNS_NAT:
		return EXPIRE(&dns_nat, struct flow_key);
	case NOTED_UDP_LOCAL:
		return EXPIRE(&udp_local_addrs, struct udp_local_key);
	case NOTED_FRAGS:
		return EXPIRE(&frag_verdicts, struct frag_key);
	case NOTED_QUERIES:
		return EXPIRE(&dns_query_src, struct dns_query_key);
	}
	return false;
}

struct expiry {
	struct __sk_buff *skb;
	int taken;
};

static long expire_one(__u64 i, void *ctx)
{
	struct expiry *e = ctx;
	struct expire_query query;

	if (bpf_skb_load_bytes(e->skb, i * sizeof(query), &query,
			       sizeof(query)))
		return 1;
	e->taken += take_out(&query);
	return 0;
}

/* Takes entries out for the daemon, unless they were of use since the daemon
 * looked; how many went. It runs with softirqs off, so nothing on this CPU sees
 * an entry on its way out: net/bpf/test_run.c, bpf_test_run().
 */
SEC("tc")
int expire(struct __sk_buff *skb)
{
	struct expiry e = { .skb = skb };

	bpf_loop(EXPIRE_MAX, expire_one, &e, 0);
	return e.taken;
}

/* Whether packets for the LAN host of a flow would still reach it, as far as the
 * kernel knows: the neighbour they go to may be there, and no other device has
 * the address now. via: that neighbour, if there is a way. The routing table does
 * not tell where a link-local address is.
 */
static __noinline bool reaches(struct __sk_buff *skb,
			       const struct flow_key *key __arg_nonnull,
			       __u64 who, struct neighbour *via __arg_nonnull)
{
	struct bpf_fib_lookup fib = { .ifindex = key->ifindex };
	const struct ip *ip = &key->saddr;
	struct mac mac = {};
	long ret;

	if (link_local(ip))
		return true;
	if (is_v4(ip)) {
		fib.family = AF_INET;
		fib.ipv4_dst = ip->a[3];
	} else {
		fib.family = AF_INET6;
		__builtin_memcpy(fib.ipv6_dst, ip, sizeof(*ip));
	}
	/* or the length of the questions is held against the MTU */
	fib.tot_len = 1;
	ret = bpf_fib_lookup(skb, &fib, sizeof(fib), BPF_FIB_LOOKUP_OUTPUT);
	if ((ret != BPF_FIB_LKUP_RET_SUCCESS &&
	     ret != BPF_FIB_LKUP_RET_NO_NEIGH) ||
	    fib.ifindex != key->ifindex)
		return false;
	via->ifindex = fib.ifindex;
	if (fib.family == AF_INET)
		map4(&via->ip, fib.ipv4_dst);
	else
		copy6(&via->ip, fib.ipv6_dst);
	if (ret == BPF_FIB_LKUP_RET_NO_NEIGH)
		return false;
	__builtin_memcpy(mac.a, fib.dmac, ETH_ALEN);
	return !same_ip(&via->ip, ip) || sender(&mac) == who;
}

/* A flow that is still to be asked about leaves its neighbour in via. */
static __noinline void hush(struct __sk_buff *skb,
			    const struct silence_query *query __arg_nonnull,
			    struct neighbour *via __arg_nonnull)
{
	__s32 idle = seconds() - NOTED_SEEN(query->state);
	struct flow *f = flow_find(&lan_flows, &query->key);
	bool there;

	if (!f || noted_state(&f->noted) != query->state)
		return;
	there = reaches(skb, &query->key, f->noted.source, via);
	if (idle <= UDP_IDLE || (there && idle <= TCP_QUIET &&
				 !(NOTED_BITS(query->state) & FLOW_OVER)))
		return;
	via->ifindex = 0;
	__sync_val_compare_and_swap(&f->noted.state, query->state,
				    query->state | (__u64)FLOW_SILENT << 32);
}

struct silencing {
	struct __sk_buff *skb;
	int answered;
};

static long hush_one(__u64 i, void *ctx)
{
	struct silencing *s = ctx;
	struct silence_query query;
	struct neighbour via = {};

	if (bpf_skb_load_bytes(s->skb, i * sizeof(query), &query,
			       sizeof(query)))
		return 1;
	hush(s->skb, &query, &via);
	if (bpf_skb_store_bytes(s->skb, i * sizeof(query), &via, sizeof(via),
				0))
		return 1;
	s->answered++;
	return 0;
}

/* Marks the connections of LAN hosts that count as over although nobody said so:
 * silent for as long as a datagram's flow lasts, if the LAN host is not there any
 * more or one end has finished, and otherwise for as long as a connection may be.
 * They are kept, and go on as soon as the LAN host sends. Returns how many of the
 * questions have their answer.
 */
SEC("tc")
int silence(struct __sk_buff *skb)
{
	struct silencing s = { .skb = skb };

	bpf_loop(SILENCE_MAX, hush_one, &s, 0);
	return s.answered;
}

char LICENSE[] SEC("license") = "GPL";
