// SPDX-License-Identifier: GPL-2.0-or-later
/* Connections that wait for the Shadowsocks client, see handshake.h.
 *
 * Instead of delivering a SYN, the programs pass it here, see announce(). The
 * client is asked to connect to the server. Once it has, the SYN is sent again,
 * and the kernel completes the handshake. If the server refuses the connection,
 * the sender receives a RST. If the server does not respond, neither does the
 * daemon, and the sender keeps trying as with any other host: each
 * retransmission of the SYN arrives here and repeats the process.
 *
 * SYNs are therefore stored without any further state. An entry that has been
 * overwritten is restored by the next retransmission.
 */
#define pr_fmt(...) "handshake: " __VA_ARGS__
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <sys/socket.h>
#include "handshake.h"
#include "map.h"
#include "shadowsocks.h"
#include "bpf/config.h"
#include "lib/log.h"
#include "lib/loop.h"
#include "ss/expect.h"

#define LOOPBACK_IFINDEX 1
#define SYNS 1024
/* option without a meaning, RFC 9293 3.2 */
#define OPTION_NOP 1

static struct syn syns[SYNS];
static struct ring_buffer *ring;
/* Packets of LAN hosts are sent as frames on the interface they arrived on. The
 * local ones are routed again like the original: a frame with a loopback
 * address would be discarded when received, see ip_route_input_slow().
 */
static int frames = -1, raw4 = -1, raw6 = -1;
static struct watch client;

/* Most ports have the same parity, see __inet_hash_connect(). */
static struct syn *slot(__be16 sport)
{
	return &syns[ntohs(sport) / 2 % SYNS];
}

static __u32 sum_of(const void *data, size_t len, __u32 sum)
{
	const __u8 *b = data;
	size_t i;

	for (i = 0; i < len; i++)
		sum += i % 2 ? b[i] : b[i] << 8;
	return sum;
}

static __u16 fold(__u32 sum)
{
	sum = (sum & 0xffff) + (sum >> 16);
	return (sum & 0xffff) + (sum >> 16);
}

static __u32 be16_at(const __u8 *b)
{
	return b[0] << 8 | b[1];
}

static bool ipv4(const struct syn *syn)
{
	return syn->packet[0] >> 4 == 4;
}

/* Offset of the source address, which is followed by the destination. */
static size_t addrs_of(const struct syn *syn)
{
	return ipv4(syn) ? offsetof(struct iphdr, saddr) :
			   offsetof(struct ipv6hdr, saddr);
}

static size_t addr_len(const struct syn *syn)
{
	return ipv4(syn) ? sizeof(struct in_addr) : sizeof(struct in6_addr);
}

/* Length of the TCP segment, without the padding of a short frame. 0 if the
 * packet is too short.
 */
static size_t segment_len(const struct syn *syn)
{
	const __u8 *ip = syn->packet;
	const size_t len =
		ipv4(syn) ? be16_at(ip + offsetof(struct iphdr, tot_len)) :
			    sizeof(struct ipv6hdr) +
				    be16_at(ip + offsetof(struct ipv6hdr,
							  payload_len));

	return len > syn->l4 ? len - syn->l4 : 0;
}

static __u32 pseudo_sum(const struct syn *syn)
{
	return sum_of(syn->packet + addrs_of(syn), 2 * addr_len(syn),
		      IPPROTO_TCP + segment_len(syn));
}

static void put_check(struct syn *syn, __u32 sum)
{
	const __be16 check = htons(~fold(sum));

	memcpy(syn->packet + syn->l4 + offsetof(struct tcphdr, check), &check,
	       sizeof(check));
}

/* Complete the checksum. If the sender is on this host, it only covers the
 * pseudo header, because it would be completed by a network device. Returns
 * false for a damaged packet.
 */
static bool complete(struct syn *syn)
{
	const __u8 *segment = syn->packet + syn->l4;
	const size_t len = segment_len(syn);
	__u32 pseudo;

	if (len < sizeof(struct tcphdr) || syn->l4 + len > syn->len)
		return false;
	pseudo = pseudo_sum(syn);
	if (fold(sum_of(segment, len, pseudo)) == 0xffff)
		return true;
	if (be16_at(segment + offsetof(struct tcphdr, check)) != fold(pseudo))
		return false;
	put_check(syn, sum_of(segment, len, 0));
	return true;
}

static void swap_bytes(__u8 *a, size_t len)
{
	__u8 tmp[16];

	memcpy(tmp, a, len);
	memcpy(a, a + len, len);
	memcpy(a + len, tmp, len);
}

/* Turn the SYN into the RST that rejects it, RFC 9293 3.10.7.1. */
static void make_reset(struct syn *syn)
{
	__u8 *segment = syn->packet + syn->l4;
	const size_t len = segment_len(syn);
	struct tcphdr was, rst;

	memcpy(&was, segment, sizeof(was));
	rst = (struct tcphdr){ .source = was.dest,
			       .dest = was.source,
			       .ack_seq = htonl(ntohl(was.seq) + 1),
			       .doff = was.doff,
			       .rst = 1,
			       .ack = 1 };
	memcpy(segment, &rst, sizeof(rst));
	memset(segment + sizeof(rst), OPTION_NOP, len - sizeof(rst));
	swap_bytes(syn->eth, ETH_ALEN);
	swap_bytes(syn->packet + addrs_of(syn), addr_len(syn));
	put_check(syn, sum_of(segment, len, pseudo_sum(syn)));
	syn->mark = 0;
}

static bool send_frame(struct syn *syn)
{
	const struct sockaddr_ll to = {
		.sll_family = AF_PACKET,
		.sll_protocol = htons(ipv4(syn) ? ETH_P_IP : ETH_P_IPV6),
		.sll_ifindex = (int)syn->ifindex,
	};

	return !setsockopt(frames, SOL_SOCKET, SO_MARK, &syn->mark,
			   sizeof(syn->mark)) &&
	       sendto(frames, syn->eth, sizeof(syn->eth) + syn->len,
		      MSG_DONTWAIT, (const void *)&to, sizeof(to)) >= 0;
}

static bool send_packet(struct syn *syn)
{
	struct sockaddr_in to4 = { .sin_family = AF_INET };
	struct sockaddr_in6 to6 = { .sin6_family = AF_INET6,
				    .sin6_scope_id = syn->bound };
	const __u8 *to = syn->packet + addrs_of(syn) + addr_len(syn);
	const bool v4 = ipv4(syn);
	const int fd = v4 ? raw4 : raw6;

	if (v4)
		memcpy(&to4.sin_addr, to, sizeof(to4.sin_addr));
	else
		memcpy(&to6.sin6_addr, to, sizeof(to6.sin6_addr));
	return !setsockopt(fd, SOL_SOCKET, SO_MARK, &syn->mark,
			   sizeof(syn->mark)) &&
	       !setsockopt(fd, SOL_SOCKET, SO_BINDTOIFINDEX, &syn->bound,
			   sizeof(syn->bound)) &&
	       sendto(fd, syn->packet, syn->len, MSG_DONTWAIT,
		      v4 ? (void *)&to4 : (void *)&to6,
		      v4 ? sizeof(to4) : sizeof(to6)) >= 0;
}

static int on_syn(void *ctx, void *data, size_t size)
{
	const struct syn *arrived = data;
	struct syn *syn = slot(arrived->from.port);
	struct expected e = { .sport = arrived->from.port,
			      .dport = arrived->to.port,
			      .port = arrived->port };

	(void)ctx;
	(void)size;
	*syn = *arrived;
	if (!complete(syn)) {
		syn->len = 0;
		return 0;
	}
	memcpy(&e.from, &syn->from.ip, sizeof(e.from));
	memcpy(&e.to, &syn->to.ip, sizeof(e.to));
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

static bool is_for(const struct syn *syn, const struct expected *e)
{
	return syn->len && syn->from.port == e->sport &&
	       syn->to.port == e->dport &&
	       !memcmp(&syn->from.ip, &e->from, sizeof(e->from)) &&
	       !memcmp(&syn->to.ip, &e->to, sizeof(e->to));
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
		if (!(syn->ifindex == LOOPBACK_IFINDEX ? send_packet(syn) :
							 send_frame(syn)))
			pr_ratelimited(LOG_WARNING, "failed to send packet: %s",
				       strerror(errno));
		syn->len = 0;
	}
}

static int raw_socket(int family, int protocol)
{
	int fd = socket(family, SOCK_RAW | SOCK_CLOEXEC, protocol);

	/* IPv6 may be disabled in the kernel */
	if (fd < 0 && !(family == AF_INET6 && errno == EAFNOSUPPORT))
		die("raw socket: %s", strerror(errno));
	return fd;
}

void handshake_init(void)
{
	static struct watch announced = { .fd = -1, .ready = on_syns };
	int ends[2];

	/* these protocols do not receive anything */
	frames = raw_socket(AF_PACKET, 0);
	raw4 = raw_socket(AF_INET, IPPROTO_RAW);
	raw6 = raw_socket(AF_INET6, IPPROTO_RAW);
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ends))
		die("socketpair: %s", strerror(errno));
	client = (struct watch){ .fd = ends[0], .ready = on_reply };
	shadowsocks_give("-e", ends[1]);
	ring = ring_buffer__new(bpf_map__fd(skel->maps.syns), on_syn, NULL,
				NULL);
	if (!ring)
		die("ring buffer: %s", strerror(errno));
	announced.fd = ring_buffer__epoll_fd(ring);
	if (!watch_set(&client, EPOLLIN) || !watch_set(&announced, EPOLLIN))
		die("out of memory");
}
