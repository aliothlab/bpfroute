// SPDX-License-Identifier: GPL-2.0-or-later
/* Netlink requests, see nl.h. */
#define pr_fmt(...) "net: " __VA_ARGS__
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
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
		die("netlink: message too long for attribute %d", type);
	a->rta_type = type;
	a->rta_len = RTA_LENGTH(len);
	memcpy(RTA_DATA(a), data, len);
	req->h.nlmsg_len = at + RTA_ALIGN(a->rta_len);
}

void nl_put_ip(struct nl_req *req, int type, const struct ip *ip)
{
	if (is_v4(ip))
		nl_put(req, type, &ip->a[3], sizeof(ip->a[3]));
	else
		nl_put(req, type, ip, sizeof(*ip));
}

void nl_copy_ip(struct ip *ip, int family, const void *data)
{
	*ip = (struct ip){};
	if (family == AF_INET) {
		ip->a[2] = MAPPED;
		memcpy(&ip->a[3], data, sizeof(ip->a[3]));
	} else {
		memcpy(ip, data, sizeof(*ip));
	}
}

void nl_read_ip(struct ip *ip, int family, const struct rtattr *a)
{
	nl_copy_ip(ip, family, RTA_DATA(a));
}

size_t nl_nest(struct nl_req *req, int type)
{
	size_t at = NLMSG_ALIGN(req->h.nlmsg_len);

	nl_put(req, type | NLA_F_NESTED, "", 0);
	return at;
}

void nl_nest_end(struct nl_req *req, size_t nest)
{
	struct rtattr *a = (void *)((char *)req + nest);

	a->rta_len = req->h.nlmsg_len - nest;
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

static bool dump_once(int protocol, struct nlmsghdr *req,
		      const struct nl_walker *w, bool *interrupted)
{
	static char buf[65536];
	int fd = nl_open(protocol, 0), one = 1;
	bool done = false;
	struct nlmsghdr *h;
	int err = 0;
	ssize_t n;

	setsockopt(fd, SOL_NETLINK, NETLINK_GET_STRICT_CHK, &one, sizeof(one));
	*interrupted = false;
	if (send(fd, req, req->nlmsg_len, 0) < 0)
		err = errno;
	while (!done && !err) {
		n = recv(fd, buf, sizeof(buf), 0);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			err = n ? errno : EIO;
			break;
		}
		for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, n);
		     h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_flags & NLM_F_DUMP_INTR)
				*interrupted = true;
			done = h->nlmsg_type == NLMSG_DONE ||
			       h->nlmsg_type == NLMSG_ERROR;
			/* NLMSG_ERROR and NLMSG_DONE both start with the error
			 * code
			 */
			if (done && NLMSG_PAYLOAD(h, 0) >= sizeof(int))
				err = -*(int *)NLMSG_DATA(h);
			if (done)
				break;
			w->each(w->ctx, h);
		}
	}
	close(fd);
	errno = err;
	return !err;
}

bool nl_walk(int protocol, struct nlmsghdr *req, const struct nl_walker *w)
{
	bool interrupted, ok;
	int tries = 0;

	req->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	do {
		if (w->begin)
			w->begin(w->ctx);
		ok = dump_once(protocol, req, w, &interrupted);
	} while (interrupted && ++tries < 5);
	if (ok && interrupted)
		errno = EAGAIN;
	return ok && !interrupted;
}

int nl_close_socket(int family, int protocol, const struct inet_diag_sockid *id)
{
	struct {
		struct nlmsghdr h;
		struct inet_diag_req_v2 r;
	} req = {
		.h = { .nlmsg_len = sizeof(req), .nlmsg_type = SOCK_DESTROY },
		.r = { .sdiag_family = family,
		       .sdiag_protocol = protocol,
		       .idiag_states = ~0U,
		       .id = *id },
	};

	return nl_request(NETLINK_SOCK_DIAG, &req.h);
}

/* Errors are ignored: the interface may be gone, or the table full. */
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

	nl_put_ip(&req, NDA_DST, &who->ip);
	nl_request(NETLINK_ROUTE, &req.h);
}

bool nl_absent(int err, int family)
{
	return err == ENOENT || err == ESRCH || err == EEXIST ||
	       (family == AF_INET6 &&
		(err == EAFNOSUPPORT || err == EOPNOTSUPP));
}
