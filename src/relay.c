// SPDX-License-Identifier: GPL-2.0-or-later
/* A query was sent to the port of the relay by the programs, which note who asks:
 * see relay.h. One over UDP is known by its number, which it carries as its
 * priority, one over TCP by what the connection began with.
 */
#define _GNU_SOURCE
#include <string.h>
#include <unistd.h>
#include <linux/bpf.h>
#include <sys/socket.h>
#include <bpf/bpf.h>
#include "address.h"
#include "entry.h"
#include "message.h"
#include "relay.h"
#include "stats.h"
#include "bpf/stats.h"

static int sock_info_fd;
static int dns_query_src_fd;

void relay_init(int sockets, int queries)
{
	sock_info_fd = sockets;
	dns_query_src_fd = queries;
}

int relay_needs(int fd)
{
	if (fd >= 0)
		sock_info_fd = fd;
	return sock_info_fd;
}

__u32 relay_caps(void)
{
	return 0;
}

bool relay_options(int udp, int tcp)
{
	int on = 1;

	(void)tcp;
	return !setsockopt(udp, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on,
			   sizeof(on)) &&
	       !setsockopt(udp, SOL_SOCKET, SO_RCVPRIORITY, &on, sizeof(on));
}

/* The programs know it by its port. */
void relay_listening(int udp, int tcp)
{
	(void)udp;
	(void)tcp;
}

static bool asked_by(const struct dns_query_key *key,
		     struct dns_query_src *query)
{
	if (key->number && noted_take(dns_query_src_fd, key, query))
		return true;
	stats_count(STAT_RELAY_UNKNOWN);
	return false;
}

size_t relay_receive(int fd, struct asker *asker, __u8 *msg, size_t size)
{
	char control[CMSG_SPACE(sizeof(struct in6_pktinfo)) +
		     CMSG_SPACE(sizeof(__u32))];
	struct dns_query_key key = { .proto = IPPROTO_UDP };
	struct iovec iov = { msg, size };
	struct msghdr mh = { .msg_name = &asker->client,
			     .msg_namelen = sizeof(asker->client),
			     .msg_iov = &iov,
			     .msg_iovlen = 1,
			     .msg_control = control,
			     .msg_controllen = sizeof(control) };
	struct in6_pktinfo info;
	struct cmsghdr *cm;
	ssize_t n;

	*asker = (struct asker){};
	n = recvmsg(fd, &mh, MSG_DONTWAIT);
	if (n < MESSAGE_HEAD || mh.msg_namelen != sizeof(asker->client) || msg[2] & 0x80)
		return 0;
	for (cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
		if (cm->cmsg_level == IPPROTO_IPV6 &&
		    cm->cmsg_type == IPV6_PKTINFO) {
			memcpy(&info, CMSG_DATA(cm), sizeof(info));
			asker->local.sin6_addr = info.ipi6_addr;
			asker->local.sin6_scope_id = info.ipi6_ifindex;
		} else if (cm->cmsg_level == SOL_SOCKET &&
			   cm->cmsg_type == SO_PRIORITY) {
			memcpy(&key.number, CMSG_DATA(cm), sizeof(key.number));
		}
	}
	return asked_by(&key, &asker->query) ? n : 0;
}

/* the connection's two ends and what its first packet began with */
bool relay_accepted(int fd, struct asker *asker)
{
	struct sockaddr_in6 *peer = &asker->client, local;
	socklen_t len = sizeof(*peer), local_len = sizeof(local);
	struct dns_query_key key = { .proto = IPPROTO_TCP };
	struct sock_info info;

	*asker = (struct asker){};
	if (getpeername(fd, (struct sockaddr *)peer, &len) ||
	    getsockname(fd, (struct sockaddr *)&local, &local_len) ||
	    bpf_map_lookup_elem(sock_info_fd, &fd, &info))
		return false;
	key.port = peer->sin6_port;
	key.number = info.isn;
	memcpy(&key.from, &peer->sin6_addr, sizeof(key.from));
	memcpy(&key.to, &local.sin6_addr, sizeof(key.to));
	return asked_by(&key, &asker->query);
}

void relay_prepare(__u8 *msg, size_t n)
{
	(void)msg;
	(void)n;
}

void relay_answer(int fd, const struct asker *asker, __u8 *msg, size_t n)
{
	const struct sockaddr_in6 *local = &asker->local;
	char control[CMSG_SPACE(sizeof(struct in6_pktinfo))] = {};
	struct iovec iov = { msg, n };
	struct msghdr mh = { .msg_name = (void *)&asker->client,
			     .msg_namelen = sizeof(asker->client),
			     .msg_iov = &iov,
			     .msg_iovlen = 1,
			     .msg_control = control,
			     .msg_controllen = sizeof(control) };
	struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
	struct in6_pktinfo info = { .ipi6_addr = local->sin6_addr };

	/* the same address may be on every link */
	if (IN6_IS_ADDR_LINKLOCAL(&info.ipi6_addr))
		info.ipi6_ifindex = local->sin6_scope_id;
	cm->cmsg_level = IPPROTO_IPV6;
	cm->cmsg_type = IPV6_PKTINFO;
	cm->cmsg_len = CMSG_LEN(sizeof(info));
	memcpy(CMSG_DATA(cm), &info, sizeof(info));
	sendmsg(fd, &mh, MSG_DONTWAIT);
}

bool relay_bind(int fd, __u8 out, const struct asker *asker)
{
	struct sock_info info = { .kind = SOCK_NETNS_SELF, .forced = out + 1 };

	(void)asker;
	return !bpf_map_update_elem(sock_info_fd, &fd, &info, BPF_ANY);
}
