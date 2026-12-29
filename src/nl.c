// SPDX-License-Identifier: GPL-2.0-or-later
/* Requests to the kernel by netlink: see nl.h. */
#define pr_fmt(...) "net: " __VA_ARGS__
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include "address.h"
#include "nl.h"
#include "lib/log.h"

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
