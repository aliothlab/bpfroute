// SPDX-License-Identifier: GPL-2.0-or-later
/* Without this, the kernel would complete the handshake with the listening socket
 * of the client before the client connects to the server. While the server is
 * unreachable, apps would be connected to nothing and could not tell.
 *
 * The program that redirects connections passes the SYN here instead of
 * delivering it. The client is asked to connect to the server. Once it has, the
 * SYN is sent on lo, and the kernel completes the handshake. If the server
 * refuses the connection, the app receives a RST. If it does not respond, the app
 * does not receive anything, and keeps trying like with any other host: each
 * retransmission of the SYN arrives here and repeats the process.
 *
 * SYNs are therefore stored without any further state. An entry that has been
 * overwritten is restored by the next retransmission.
 */
#define pr_fmt(...) "handshake: " __VA_ARGS__
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/virtio_net.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <bpf/libbpf.h>
#include "conf.h"
#include "handshake.h"
#include "map.h"
#include "shadowsocks.h"
#include "bpf/android.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/loop.h"
#include "ss/expect.h"

#define LOOPBACK_IFINDEX 1
#define SYNS 1024

static struct syn syns[SYNS];
static struct ring_buffer *ring;
/* packet socket, and the socket pair shared with the client */
static int lo = -1;
static struct watch client = { .fd = -1 };

/* Most apps use ports of the same parity, see __inet_hash_connect(). */
static struct syn *slot(__be16 sport)
{
	return &syns[ntohs(sport) / 2 % SYNS];
}

static int on_syn(void *ctx, void *data, size_t size)
{
	const struct syn *syn = data;
	struct expected e = { .sport = syn->key.sport,
			      .dport = syn->key.dport,
			      .port = conf->outs[syn->out].port };

	(void)ctx;
	(void)size;
	*slot(syn->key.sport) = *syn;
	memcpy(&e.from, &syn->key.saddr, sizeof(e.from));
	memcpy(&e.to, &syn->key.daddr, sizeof(e.to));
	if (send(client.fd, &e, sizeof(e), MSG_DONTWAIT | MSG_NOSIGNAL) < 0)
		pr_ratelimited(LOG_WARNING,
			       "failed to pass connection to client: %s",
			       strerror(errno));
	return 0;
}

static void on_syns(struct watch *w, uint32_t events)
{
	(void)w;
	(void)events;
	ring_buffer__consume(ring);
}

/* Turn the SYN into the RST that rejects it, RFC 9293 3.10.7.1. The checksum
 * remains valid, because it does not depend on the order of the addresses and
 * the length does not change.
 */
static void make_reset(struct syn *syn)
{
	struct tcphdr *tcp = (void *)(syn->packet + syn->tcp);
	const size_t alen = syn->v6 ? 16 : 4;
	__u8 *from = syn->packet + (syn->v6 ? 8 : 12), tmp[16];
	const __be16 port = tcp->source;

	memcpy(tmp, from, alen);
	memcpy(from, from + alen, alen);
	memcpy(from + alen, tmp, alen);
	tcp->source = tcp->dest;
	tcp->dest = port;
	tcp->ack_seq = htonl(ntohl(tcp->seq) + 1);
	tcp->seq = 0;
	tcp->th_flags = TH_RST | TH_ACK;
	tcp->window = 0;
	memset(tcp + 1, TCPOPT_NOP, syn->len - syn->tcp - sizeof(*tcp));
}

/* Send the packet on lo, where it is received with the mark. */
static void deliver(struct syn *syn)
{
	struct virtio_net_hdr sum = {
		.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM,
		.csum_start = ETH_HLEN + syn->tcp,
		.csum_offset = offsetof(struct tcphdr, check),
	};
	struct ethhdr eth = { .h_proto =
				      htons(syn->v6 ? ETH_P_IPV6 : ETH_P_IP) };
	struct sockaddr_ll to = { .sll_family = AF_PACKET,
				  .sll_protocol = eth.h_proto,
				  .sll_ifindex = LOOPBACK_IFINDEX };
	struct iovec v[] = { { &sum, sizeof(sum) },
			     { &eth, sizeof(eth) },
			     { syn->packet, syn->len } };
	struct msghdr m = { .msg_name = &to,
			    .msg_namelen = sizeof(to),
			    .msg_iov = v,
			    .msg_iovlen = ARRAY_SIZE(v) };

	if (setsockopt(lo, SOL_SOCKET, SO_MARK, &syn->mark,
		       sizeof(syn->mark)) ||
	    sendmsg(lo, &m, MSG_DONTWAIT) < 0)
		pr_ratelimited(LOG_WARNING, "failed to send packet on lo: %s",
			       strerror(errno));
}

static bool is_for(const struct syn *syn, const struct expected *e)
{
	return syn->len && syn->key.sport == e->sport &&
	       syn->key.dport == e->dport &&
	       !memcmp(&syn->key.saddr, &e->from, sizeof(e->from)) &&
	       !memcmp(&syn->key.daddr, &e->to, sizeof(e->to));
}

static void on_reply(struct watch *w, uint32_t events)
{
	struct expected e;
	struct syn *syn;

	(void)events;
	while (recv(w->fd, &e, sizeof(e), MSG_DONTWAIT) == sizeof(e)) {
		syn = slot(e.sport);
		if (!is_for(syn, &e))
			continue;
		if (e.refused)
			make_reset(syn);
		deliver(syn);
		syn->len = 0;
	}
}

void handshake_start(void)
{
	static struct watch events = { .fd = -1, .ready = on_syns };
	const int on = 1;
	int ends[2];

	/* protocol 0: it does not receive anything */
	lo = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
	if (lo < 0 ||
	    setsockopt(lo, SOL_PACKET, PACKET_VNET_HDR, &on, sizeof(on)))
		die("packet socket: %s", strerror(errno));
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ends))
		die("socketpair: %s", strerror(errno));
	client = (struct watch){ .fd = ends[0], .ready = on_reply };
	shadowsocks_give("-e", ends[1]);
	ring = ring_buffer__new(bpf_map__fd(skel->maps.syns), on_syn, NULL,
				NULL);
	if (!ring)
		die("ring buffer: %s", strerror(errno));
	events.fd = ring_buffer__epoll_fd(ring);
	if (!watch_set(&client, EPOLLIN) || !watch_set(&events, EPOLLIN))
		die("epoll: %s", strerror(errno));
}
