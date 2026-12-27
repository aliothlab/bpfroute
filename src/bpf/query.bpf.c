// SPDX-License-Identifier: GPL-2.0-or-later
/* What the daemon and the commands ask of the kernel. These programs are only
 * ever run by hand, with the question in place of a packet.
 */
#include "flow.h"

/* `bpfroute route`: the outbound of a connection to a destination from somebody
 * that no condition names, by the code that decides it for packets.
 */
SEC("tc")
int route(struct __sk_buff *skb)
{
	struct route_query query;

	if (bpf_skb_load_bytes(skb, 0, &query, sizeof(query)))
		return OUT_REJECT;
	if (addr_is_local(&query.to.ip))
		return OUT_LOCAL;
	return route_of(query.bits |
			to_bits(&query.to.ip, query.to.port, IPPROTO_TCP));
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

char LICENSE[] SEC("license") = "GPL";
