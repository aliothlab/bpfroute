// SPDX-License-Identifier: GPL-2.0-or-later
/* Lookup of the route and the neighbour entry of an address through
 * rtnetlink(7), which requires no privileges.
 */
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include "lib/compiler.h"
#include "lib/log.h"
#include "neigh.h"

static int nl = -1;
static uint32_t seq;

struct message {
	struct nlmsghdr h;
	union {
		struct rtmsg route;
		struct ndmsg neigh;
	};
	char attrs[1024];
} __aligned(NLMSG_ALIGNTO);

void neigh_init(void)
{
	int on = 1;

	nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (nl < 0 || setsockopt(nl, SOL_NETLINK, NETLINK_GET_STRICT_CHK, &on,
				 sizeof(on)))
		die("failed to open netlink socket: %s", strerror(errno));
}

/* Send a request for an address and store the response in m. The kernel
 * processes the request before send() returns.
 */
static bool ask(struct message *m, size_t body, unsigned short type,
		const void *addr, size_t len)
{
	struct rtattr *a = (void *)((char *)m + NLMSG_LENGTH(body));
	ssize_t n;

	a->rta_type = type;
	a->rta_len = RTA_LENGTH(len);
	memcpy(RTA_DATA(a), addr, len);
	m->h.nlmsg_len = NLMSG_LENGTH(body) + a->rta_len;
	m->h.nlmsg_flags = NLM_F_REQUEST;
	m->h.nlmsg_seq = ++seq;
	if (send(nl, m, m->h.nlmsg_len, 0) < 0)
		return false;
	do {
		n = recv(nl, m, sizeof(*m), MSG_DONTWAIT);
		if (n < 0) {
			pr_ratelimited(LOG_WARNING,
				       "failed to look up neighbour: %s",
				       strerror(errno));
			return false;
		}
	} while (!NLMSG_OK(&m->h, n) || m->h.nlmsg_seq != seq);
	return m->h.nlmsg_type != NLMSG_ERROR;
}

static const struct rtattr *find_attr(const struct message *m, size_t body,
				      unsigned short type)
{
	const struct rtattr *a = (void *)((char *)m + NLMSG_LENGTH(body));
	int left = m->h.nlmsg_len - NLMSG_LENGTH(body);

	for (; RTA_OK(a, left); a = RTA_NEXT(a, left))
		if (a->rta_type == type)
			return a;
	return NULL;
}

/* Interface of a directly connected address, or 0. */
static int link_of(int family, const void *addr, size_t len)
{
	struct message m = { .h.nlmsg_type = RTM_GETROUTE,
			     .route = { .rtm_family = family,
					.rtm_dst_len = len * 8 } };
	const struct rtattr *a;
	int index = 0;

	if (!ask(&m, sizeof(m.route), RTA_DST, addr, len) ||
	    m.route.rtm_type != RTN_UNICAST ||
	    find_attr(&m, sizeof(m.route), RTA_GATEWAY) ||
	    find_attr(&m, sizeof(m.route), RTA_VIA))
		return 0;
	a = find_attr(&m, sizeof(m.route), RTA_OIF);
	if (a)
		memcpy(&index, RTA_DATA(a), sizeof(index));
	return index;
}

bool neigh_get(const struct sockaddr_in6 *peer, uint8_t mac[6])
{
	bool v4 = IN6_IS_ADDR_V4MAPPED(&peer->sin6_addr);
	const void *addr = peer->sin6_addr.s6_addr + (v4 ? 12 : 0);
	int family = v4 ? AF_INET : AF_INET6;
	size_t len = v4 ? 4 : 16;
	struct message m = { .h.nlmsg_type = RTM_GETNEIGH,
			     .neigh.ndm_family = family };
	const struct rtattr *a;

	m.neigh.ndm_ifindex = peer->sin6_scope_id;
	if (!m.neigh.ndm_ifindex)
		m.neigh.ndm_ifindex = link_of(family, addr, len);
	if (!m.neigh.ndm_ifindex ||
	    !ask(&m, sizeof(m.neigh), NDA_DST, addr, len) ||
	    m.neigh.ndm_state & (NUD_INCOMPLETE | NUD_FAILED | NUD_NOARP))
		return false;
	a = find_attr(&m, sizeof(m.neigh), NDA_LLADDR);
	if (!a || RTA_PAYLOAD(a) != 6)
		return false;
	memcpy(mac, RTA_DATA(a), 6);
	return true;
}
