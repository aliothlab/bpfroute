// SPDX-License-Identifier: GPL-2.0-or-later
/* Packets with the source address of another host, see rawip.h. */
#define _GNU_SOURCE
#include <errno.h>
#include <string.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include "rawip.h"
#include "lib/log.h"

__u32 rawip_sum(const void *data, size_t len, __u32 sum)
{
	const __u8 *b = data;
	size_t i;

	for (i = 0; i < len; i++)
		sum += i % 2 ? b[i] : b[i] << 8;
	return sum;
}

__u16 rawip_fold(__u32 sum)
{
	sum = (sum & 0xffff) + (sum >> 16);
	return (sum & 0xffff) + (sum >> 16);
}

int rawip_socket(int family, int protocol)
{
	int fd = socket(family, SOCK_RAW | SOCK_CLOEXEC, protocol);

	if (fd < 0 && !(family == AF_INET6 && errno == EAFNOSUPPORT))
		die("raw socket: %s", strerror(errno));
	return fd;
}

void rawip_open(struct rawip *r)
{
	r->v4 = rawip_socket(AF_INET, IPPROTO_RAW);
	r->v6 = rawip_socket(AF_INET6, IPPROTO_RAW);
}

/* room for the control messages of one packet */
#define CONTROL_ROOM \
	(CMSG_SPACE(sizeof(struct in6_pktinfo)) + CMSG_SPACE(sizeof(__u32)))

/* set an option for this packet only */
static void add_control(struct msghdr *m, int level, int type, const void *data,
			size_t size)
{
	struct cmsghdr *cm =
		(void *)((char *)m->msg_control + m->msg_controllen);

	cm->cmsg_level = level;
	cm->cmsg_type = type;
	cm->cmsg_len = CMSG_LEN(size);
	memcpy(CMSG_DATA(cm), data, size);
	m->msg_controllen += CMSG_SPACE(size);
}

bool rawip_send(const struct rawip *r, const struct iovec *parts, int n,
		__u32 ifindex, __u32 mark)
{
	struct sockaddr_in to4 = { .sin_family = AF_INET };
	struct sockaddr_in6 to6 = { .sin6_family = AF_INET6,
				    .sin6_scope_id = ifindex };
	struct msghdr m = { .msg_iov = (struct iovec *)parts, .msg_iovlen = n };
	char control[CONTROL_ROOM] __aligned(alignof(struct cmsghdr)) = {};
	const struct iphdr *ip = parts->iov_base;
	const struct ipv6hdr *ip6 = parts->iov_base;

	m.msg_control = control;
	if (ip->version == 4) {
		memcpy(&to4.sin_addr, &ip->daddr, sizeof(to4.sin_addr));
		m.msg_name = &to4;
		m.msg_namelen = sizeof(to4);
		add_control(&m, IPPROTO_IP, IP_PKTINFO,
			    &(struct in_pktinfo){ .ipi_ifindex = (int)ifindex },
			    sizeof(struct in_pktinfo));
	} else {
		memcpy(&to6.sin6_addr, &ip6->daddr, sizeof(to6.sin6_addr));
		m.msg_name = &to6;
		m.msg_namelen = sizeof(to6);
		add_control(&m, IPPROTO_IPV6, IPV6_PKTINFO,
			    &(struct in6_pktinfo){ .ipi6_ifindex = ifindex },
			    sizeof(struct in6_pktinfo));
	}
	/* requires a privilege */
	if (mark)
		add_control(&m, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
	return sendmsg(ip->version == 4 ? r->v4 : r->v6, &m, MSG_DONTWAIT) >= 0;
}
