/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Announce connections to a proxy before they arrive. */
#ifndef BPF_ANNOUNCE_H
#define BPF_ANNOUNCE_H

#include <linux/if_ether.h>
#include <linux/tcp.h>
#include "kernel.h"
#include "config.h"
#include "count.h"
#include "maps.h"
#include "packet.h"
#include "policy.h"

/* Pass a SYN to the daemon, which sends it again when the proxy is ready. The
 * caller must drop it. If this fails, the sender retransmits it. Returns false
 * if the packet has to be delivered now: it is not a SYN, the proxy does not
 * need this or is not running, or the packet is longer because it contains data
 * (TCP Fast Open).
 */
static __noinline __maybe_unused bool announce(struct __sk_buff *skb,
					       const struct pkt *p,
					       const struct endpoint *to,
					       __u8 out, __u32 mark)
{
	struct outbound *o = proxy(out);
	__u32 len = skb->len - p->l3;
	struct bpf_sock *sk = skb->sk;
	struct syn *syn;

	if (!o || !o->announced || !opens_connection(skb, p) || !listening(out))
		return false;
	/* two comparisons, otherwise the verifier does not know the minimum */
	if (len < sizeof(struct iphdr) + sizeof(struct tcphdr))
		return false;
	barrier_var(len);
	if (len > SYN_MAX)
		return false;
	syn = bpf_ringbuf_reserve(&syns, sizeof(*syn), 0);
	if (!syn) {
		count(STAT_INSERT_FAILED);
		return true;
	}
	__builtin_memset(syn, 0, offsetof(struct syn, packet));
	syn->from.ip = p->key.saddr;
	syn->from.port = p->key.sport;
	syn->to = *to;
	syn->ifindex = skb->ifindex;
	sk = sk ? bpf_sk_fullsock(sk) : NULL;
	syn->bound = sk ? sk->bound_dev_if : 0;
	syn->mark = mark;
	syn->port = o->port;
	syn->len = len;
	syn->l4 = p->l4 - p->l3;
	if ((p->l3 && bpf_skb_load_bytes(skb, 0, syn->eth, ETH_HLEN)) ||
	    bpf_skb_load_bytes(skb, p->l3, syn->packet, len))
		bpf_ringbuf_discard(syn, 0);
	else
		bpf_ringbuf_submit(syn, 0);
	return true;
}

#endif
