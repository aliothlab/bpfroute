// SPDX-License-Identifier: GPL-2.0-or-later
/* handshake-check: packets passed by the programs, and what is sent when the
 * client replies. The system calls are replaced.
 */
#define _GNU_SOURCE
#include <sys/socket.h>
static int fake_setsockopt(int fd, int level, int name, const void *value,
			   socklen_t len);
static ssize_t fake_sendto(int fd, const void *data, size_t len, int flags,
			   const struct sockaddr *to, socklen_t tolen);
static ssize_t fake_sendmsg(int fd, const struct msghdr *m, int flags);
#define setsockopt fake_setsockopt
#define sendto fake_sendto
#define sendmsg fake_sendmsg
#include <stdio.h>
#include <stdlib.h>
#include "../../src/handshake.c"
#include "../../src/rawip.c"
#undef setsockopt
#undef sendto
#undef sendmsg

struct bpfroute_bpf *skel;
static __u8 sent[256];
static size_t nsent;
static __u32 mark, bound;
static int sent_on, daemon_end;
static bool good = true;

static int fake_setsockopt(int fd, int level, int name, const void *value,
			   socklen_t len)
{
	(void)fd;
	(void)level;
	(void)name;
	memcpy(&mark, value, len);
	return 0;
}

static ssize_t fake_sendto(int fd, const void *data, size_t len, int flags,
			   const struct sockaddr *to, socklen_t tolen)
{
	(void)flags;
	(void)to;
	(void)tolen;
	sent_on = fd;
	nsent = len;
	memcpy(sent, data, len);
	return (ssize_t)len;
}

static ssize_t fake_sendmsg(int fd, const struct msghdr *m, int flags)
{
	struct cmsghdr *cm = CMSG_FIRSTHDR(m);
	const bool v4 = cm->cmsg_level == IPPROTO_IP;
	struct in6_pktinfo at6;
	struct in_pktinfo at4;

	(void)flags;
	memcpy(v4 ? (void *)&at4 : (void *)&at6, CMSG_DATA(cm),
	       v4 ? sizeof(at4) : sizeof(at6));
	bound = v4 ? (__u32)at4.ipi_ifindex : at6.ipi6_ifindex;
	cm = CMSG_NXTHDR((struct msghdr *)m, cm);
	mark = 0;
	if (cm && cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SO_MARK)
		memcpy(&mark, CMSG_DATA(cm), sizeof(mark));
	return fake_sendto(fd, m->msg_iov->iov_base, m->msg_iov->iov_len, flags,
			   NULL, 0);
}

bool watch_set(struct watch *w, uint32_t events)
{
	w->events = events;
	return true;
}

bool log_ratelimited(struct ratelimit *l, int at, const char *fmt, ...)
{
	(void)l;
	(void)at;
	printf("# %s", fmt);
	return true;
}

void log_line(int level, const char *fmt, ...)
{
	(void)level;
	printf("# %s", fmt);
}

void log_die(const char *fmt, ...)
{
	printf("# %s", fmt);
	exit(1);
}

void shadowsocks_give(const char *option, int fd)
{
	(void)option;
	(void)fd;
}

static void check(const char *what, bool ok)
{
	if (!ok)
		printf("# FAIL %s\n", what);
	good &= ok;
}

/* A SYN with the MSS option, padded like a short Ethernet frame. */
static struct syn make_syn(bool v4, __u32 ifindex)
{
	struct syn s = { .from.port = htons(4000),
			 .to.port = htons(443),
			 .ifindex = ifindex,
			 .bound = ifindex == LOOPBACK_IFINDEX ? 3 : 0,
			 .mark = 5,
			 .port = 1234,
			 .l4 = v4 ? 20 : 40,
			 .len = v4 ? 46 : 64 };
	struct iphdr ip = { .version = 4,
			    .ihl = 5,
			    .protocol = IPPROTO_TCP,
			    .tot_len = htons(44),
			    .saddr = htonl(0xc0a84202),
			    .daddr = htonl(0x08080808) };
	struct ipv6hdr ip6 = { .version = 6,
			       .nexthdr = IPPROTO_TCP,
			       .payload_len = htons(24),
			       .saddr.s6_addr = { 0xfd, [15] = 2 },
			       .daddr.s6_addr = { 0x20, [15] = 8 } };
	/* offers ECN, RFC 3168 */
	struct tcphdr tcp = { .source = s.from.port,
			      .dest = s.to.port,
			      .seq = htonl(1000),
			      .doff = 6,
			      .syn = 1,
			      .ece = 1,
			      .cwr = 1,
			      .window = htons(1000) };

	memcpy(s.eth, "\2\2\2\2\2\2\1\1\1\1\1\1", 2 * ETH_ALEN);
	memcpy(s.eth + 2 * ETH_ALEN, v4 ? "\x08\0" : "\x86\xdd", 2);
	memcpy(s.packet, v4 ? (void *)&ip : (void *)&ip6, s.l4);
	memcpy(s.packet + s.l4, &tcp, sizeof(tcp));
	memcpy(s.packet + s.l4 + sizeof(tcp), "\2\4\5\264", 4);
	if (v4)
		memset(s.packet + 44, 0xee, 2);
	return s;
}

static void set_check(struct syn *s, __u16 sum)
{
	s->packet[s->l4 + 16] = sum >> 8;
	s->packet[s->l4 + 17] = sum & 0xff;
}

/* the length in the IP header */
static void set_len(struct syn *s, bool v4, __u8 len)
{
	s->packet[v4 ? 3 : 5] = len;
}

static __u32 pseudo_of(const __u8 *packet, size_t l4, size_t len)
{
	return packet[0] >> 4 == 4 ?
		       rawip_sum(packet + 12, 8,
				 IPPROTO_TCP + (__u32)(len - l4)) :
		       rawip_sum(packet + 8, 32,
				 IPPROTO_TCP + (__u32)(len - l4));
}

static bool sum_holds(const __u8 *packet, size_t l4, size_t len)
{
	return rawip_fold(rawip_sum(packet + l4, len - l4,
				    pseudo_of(packet, l4, len))) == 0xffff;
}

/* Pass a packet, and return whether the client was asked. */
static bool announce(struct syn *s, struct expected *e)
{
	nsent = 0;
	on_syn(NULL, s, sizeof(*s));
	return recv(daemon_end, e, sizeof(*e), MSG_DONTWAIT) == sizeof(*e);
}

static void reply(struct expected *e, bool refused)
{
	e->refused = refused;
	send(daemon_end, e, sizeof(*e), 0);
	on_reply(&client, EPOLLIN);
}

static void test_delivery(bool v4, bool local, bool partial)
{
	struct syn s = make_syn(v4, local ? LOOPBACK_IFINDEX : 7);
	const size_t len = v4 ? 44 : 64, l2 = local ? 0 : ETH_HLEN;
	const __u32 pseudo = pseudo_of(s.packet, s.l4, len);
	struct expected e = {}, other;

	set_check(&s, partial ? rawip_fold(pseudo) :
				~rawip_fold(rawip_sum(s.packet + s.l4,
						      len - s.l4, pseudo)));
	check("the client is asked", announce(&s, &e));
	check("addresses", e.port == 1234 && e.sport == s.from.port &&
				   e.dport == s.to.port && !e.refused);
	check("nothing is sent before the reply", !nsent);
	other = e;
	other.to.s6_addr[15] ^= 1;
	reply(&other, false);
	check("reply for another connection", !nsent);
	reply(&e, false);
	check("the packet is sent", nsent == l2 + s.len && mark == 5 &&
					    sent_on == (!local ? frames :
							v4     ? packets.v4 :
								 packets.v6));
	check("same interface", !local || bound == 3);
	check("same headers", !memcmp(sent + l2, s.packet, s.l4 + 16) &&
				      (local || !memcmp(sent, s.eth, l2)));
	check("checksum", sum_holds(sent + l2, s.l4, len));
	nsent = 0;
	reply(&e, false);
	check("only once", !nsent);
}

static void test_refusal(bool v4, bool local)
{
	struct syn s = make_syn(v4, local ? LOOPBACK_IFINDEX : 7);
	const size_t len = v4 ? 44 : 64, l2 = local ? 0 : ETH_HLEN;
	const size_t at = v4 ? 12 : 8, alen = v4 ? 4 : 16;
	struct expected e = {};
	struct tcphdr rst;

	set_check(&s, rawip_fold(pseudo_of(s.packet, s.l4, len)));
	announce(&s, &e);
	reply(&e, true);
	memcpy(&rst, sent + l2 + s.l4, sizeof(rst));
	check("RST", nsent == l2 + s.len && rst.rst && rst.ack && !rst.syn &&
			     !rst.ece && !rst.cwr && rst.doff == 6);
	check("acknowledges the SYN", rst.ack_seq == htonl(1001) && !rst.seq);
	check("ports", rst.source == s.to.port && rst.dest == s.from.port);
	check("addresses",
	      !memcmp(sent + l2 + at, s.packet + at + alen, alen) &&
		      !memcmp(sent + l2 + at + alen, s.packet + at, alen));
	check("back to the sender",
	      local || (!memcmp(sent, s.eth + ETH_ALEN, ETH_ALEN) &&
			!memcmp(sent + ETH_ALEN, s.eth, ETH_ALEN)));
	check("not marked as a packet of the device", !mark);
	check("checksum of the RST", sum_holds(sent + l2, s.l4, len));
}

static void test_damaged(bool v4)
{
	struct syn s = make_syn(v4, 7);
	struct expected e;

	set_check(&s, 0x1234);
	check("wrong checksum", !announce(&s, &e));
	s = make_syn(v4, 7);
	set_len(&s, v4, 200);
	check("length beyond the packet", !announce(&s, &e));
	s = make_syn(v4, 7);
	set_len(&s, v4, 8);
	check("shorter than its header", !announce(&s, &e));
}

int main(void)
{
	int ends[2], i, failed = 0;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, ends))
		return 1;
	client.fd = ends[0];
	daemon_end = ends[1];
	frames = 100;
	packets.v4 = 101;
	packets.v6 = 102;
	puts("TAP version 13\n1..3");
	for (i = 0; i < 8; i++)
		test_delivery(i & 1, i & 2, i & 4);
	printf("%sok 1 - [HS-11] delivered after the client has connected\n",
	       good ? "" : "not ");
	failed += !good;
	good = true;
	for (i = 0; i < 4; i++)
		test_refusal(i & 1, i & 2);
	printf("%sok 2 - [HS-12] rejected if the server refuses the connection\n",
	       good ? "" : "not ");
	failed += !good;
	good = true;
	test_damaged(true);
	test_damaged(false);
	printf("%sok 3 - [HS-13] damaged packets are ignored\n",
	       good ? "" : "not ");
	return failed + !good;
}
