// SPDX-License-Identifier: GPL-2.0-or-later
/* Requests to the kernel by netlink: see nl.h. */
#define pr_fmt(...) "net: " __VA_ARGS__
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/if_arp.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include "address.h"
#include "nl.h"
#include "lib/log.h"
#include "lib/loop.h"

int nl_open(int protocol, __u32 groups)
{
	struct sockaddr_nl a = { .nl_family = AF_NETLINK, .nl_groups = groups };
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);

	if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof(a)))
		die("netlink: %s", strerror(errno));
	return fd;
}

void nl_put(struct nl_req *req, int type, const void *data, size_t len)
{
	size_t at = NLMSG_ALIGN(req->h.nlmsg_len);
	struct rtattr *a = (void *)((char *)req + at);

	if (at + RTA_SPACE(len) > sizeof(*req))
		die("netlink: no room for attribute %d", type);
	a->rta_type = type;
	a->rta_len = RTA_LENGTH(len);
	memcpy(RTA_DATA(a), data, len);
	req->h.nlmsg_len = at + RTA_ALIGN(a->rta_len);
}

int nl_request(int protocol, struct nlmsghdr *h)
{
	struct nlmsghdr *reply;
	char buf[4096];
	int fd = nl_open(protocol, 0), err = EIO;
	ssize_t n;

	h->nlmsg_flags |= NLM_F_REQUEST | NLM_F_ACK;
	if (send(fd, h, h->nlmsg_len, 0) == (ssize_t)h->nlmsg_len) {
		n = recv(fd, buf, sizeof(buf), 0);
		reply = (struct nlmsghdr *)buf;
		if (n >= (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr)) &&
		    reply->nlmsg_type == NLMSG_ERROR)
			err = -((struct nlmsgerr *)NLMSG_DATA(reply))->error;
	}
	close(fd);
	return err;
}

/* As much as the kernel puts into one message at most, netlink_dump(). Not static:
 * what is read here may have to be asked about, which reads as well.
 */
#define NL_BUFFER 32768

/* false when the kernel has nothing more to say about a dump */
static bool nl_read(int fd, int flags, void (*each)(struct nlmsghdr *h),
		    void (*lost)(void), bool *interrupted)
{
	struct sockaddr_nl from;
	socklen_t len = sizeof(from);
	char buf[NL_BUFFER];
	struct nlmsghdr *h;
	ssize_t n;

	n = recvfrom(fd, buf, sizeof(buf), flags, (struct sockaddr *)&from,
		     &len);
	if (n < 0 && errno == ENOBUFS) {
		pr_ratelimited(
			LOG_NOTICE,
			"netlink receive buffer overrun, reading everything again");
		*interrupted = true;
		if (lost)
			lost();
		return true;
	}
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return true;
	if (n <= 0)
		die("netlink: %s", strerror(errno));
	if (from.nl_pid)
		return true;
	for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
		if (h->nlmsg_flags & NLM_F_DUMP_INTR)
			*interrupted = true;
		if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR)
			return false;
		each(h);
	}
	return true;
}

void nl_dump(int type, void (*each)(struct nlmsghdr *h))
{
	struct {
		struct nlmsghdr h;
		struct rtgenmsg g;
	} req = {
		.h = { .nlmsg_len = sizeof(req),
		       .nlmsg_type = type,
		       .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP },
		.g = { .rtgen_family = AF_UNSPEC },
	};
	bool interrupted;
	int fd, tries = 0;

	do {
		fd = nl_open(NETLINK_ROUTE, 0);
		interrupted = false;
		if (send(fd, &req, sizeof(req), 0) < 0)
			die("netlink: %s", strerror(errno));
		while (nl_read(fd, 0, each, NULL, &interrupted))
			;
		close(fd);
	} while (interrupted && ++tries < 5);
}

static void (*on_change)(struct nlmsghdr *h);
static void (*on_lost)(void);

static void on_changes(struct watch *w, uint32_t events)
{
	bool interrupted;

	(void)events;
	nl_read(w->fd, MSG_DONTWAIT, on_change, on_lost, &interrupted);
}

static struct watch changes = { .fd = -1, .ready = on_changes };

void nl_watch(const int *groups, void (*each)(struct nlmsghdr *h),
	      void (*lost)(void))
{
	on_change = each;
	on_lost = lost;
	changes.fd = nl_open(NETLINK_ROUTE, 0);
	for (; *groups; groups++)
		if (setsockopt(changes.fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
			       groups, sizeof(*groups)))
			die("netlink: %s", strerror(errno));
	if (!watch_set(&changes, EPOLLIN))
		die("netlink: %s", strerror(errno));
}

__u8 nl_framing(unsigned short type)
{
	switch (type) {
	case ARPHRD_ETHER:
		return UPLINK_ETHER;
	case ARPHRD_NONE:
	case ARPHRD_PPP:
	case ARPHRD_RAWIP:
	case ARPHRD_TUNNEL:
	case ARPHRD_TUNNEL6:
	case ARPHRD_SIT:
		return UPLINK_IP;
	default:
		return 0;
	}
}

/* That one has gone, or that there is no room for it, is nothing to tell. */
void nl_ask_neighbour(const struct neighbour *who)
{
	struct nl_req req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.neigh)),
		       .nlmsg_type = RTM_NEWNEIGH,
		       .nlmsg_flags = NLM_F_CREATE },
		.neigh = { .ndm_family = is_v4(&who->ip) ? AF_INET : AF_INET6,
			   .ndm_ifindex = (int)who->ifindex,
			   .ndm_flags = NTF_USE },
	};

	if (is_v4(&who->ip))
		nl_put(&req, NDA_DST, &who->ip.a[3], 4);
	else
		nl_put(&req, NDA_DST, &who->ip, sizeof(who->ip));
	nl_request(NETLINK_ROUTE, &req.h);
}

bool nl_absent(int err, int family)
{
	return err == ENOENT || err == ESRCH || err == EEXIST ||
	       (family == AF_INET6 &&
		(err == EAFNOSUPPORT || err == EOPNOTSUPP));
}
