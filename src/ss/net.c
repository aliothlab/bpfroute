// SPDX-License-Identifier: GPL-2.0-or-later
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include "confine.h"
#include "history.h"
#include "lib/log.h"
#include "net.h"

int starter_pidfd = -1;
static int helper = -1;

const char *net_addr_str(const struct sockaddr_in6 *a)
{
	static char out[INET6_ADDRSTRLEN + 8];
	char ip[INET6_ADDRSTRLEN];
	const struct in6_addr *i = &a->sin6_addr;

	if (IN6_IS_ADDR_V4MAPPED(i)) {
		inet_ntop(AF_INET, i->s6_addr + 12, ip, sizeof(ip));
		snprintf(out, sizeof(out), "%s:%d", ip, ntohs(a->sin6_port));
	} else {
		inet_ntop(AF_INET6, i, ip, sizeof(ip));
		snprintf(out, sizeof(out), "[%s]:%d", ip, ntohs(a->sin6_port));
	}
	return out;
}

void net_authenticated(const struct server *s, const struct sockaddr_in6 *peer,
		       const char *what)
{
	struct past past = history_address(s, &peer->sin6_addr);

	if (past.received)
		return;
	/* one that is not written is said the next time it comes */
	if (!server_log_ratelimited(
		    &s->limits->authenticated, LOG_NOTICE, s,
		    "authenticated %s from %s: address not seen in the last %u s",
		    what, net_addr_str(peer), past.age_s))
		history_drop_address();
}

/* For options that every kernel this runs on has. */
void net_setsockopt(int fd, int level, int option, int value)
{
	if (setsockopt(fd, level, option, &value, sizeof(value)))
		pr_ratelimited(LOG_WARNING,
			       "failed to set socket option %d/%d: %s", level,
			       option, strerror(errno));
}

int net_socket(int type)
{
	int fd = socket(AF_INET6, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd >= 0)
		net_setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, 0);
	return fd;
}

/* Whether to try again. */
static bool absent(const char *what, const char *name,
		   const struct sockaddr_in6 *at, bool *said)
{
	struct pollfd gone = { .fd = starter_pidfd, .events = POLLIN };

	if (errno != EADDRNOTAVAIL)
		return false;
	if (!*said)
		pr_warn("%s %s: failed to listen on %s: %s, retrying every 1 s",
			what, name, net_addr_str(at), strerror(EADDRNOTAVAIL));
	*said = true;
	if (poll(&gone, 1, 1000) > 0)
		exit(0);
	return true;
}

int net_listen(const struct listening *place, int type, bool transparent,
	       const char *what, const char *name)
{
	const struct sockaddr_in6 *at = &place->at;
	int fd = net_socket(type);
	bool said = false;
	int on = 1;

	if (fd < 0)
		die("%s %s: failed to create socket: %s", what, name,
		    strerror(errno));
	if (!place->both && !IN6_IS_ADDR_V4MAPPED(&at->sin6_addr))
		net_setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, 1);
	/* A connection may still be on its way out. A client answers from other
	 * addresses with any port, this one too: both sockets have to allow
	 * that. That nobody else makes use of it, the kernel programs see to.
	 */
	net_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, 1);
	/* this one is for IPv6 too: both are the same bit */
	if (transparent &&
	    setsockopt(fd, IPPROTO_IPV6, IPV6_TRANSPARENT, &on, sizeof(on)))
		die("%s %s: failed to set IPV6_TRANSPARENT: %s, CAP_NET_RAW needed",
		    what, name, strerror(errno));
	while (bind(fd, (const void *)at, sizeof(*at)) ||
	       (type == SOCK_STREAM && listen(fd, SOMAXCONN)))
		if (!absent(what, name, at, &said))
			die("%s %s: failed to listen on %s, %s: %s", what, name,
			    net_addr_str(at),
			    type == SOCK_STREAM ? "TCP" : "UDP",
			    strerror(errno));
	return fd;
}

bool net_inside(const struct in6_addr *a)
{
	const uint8_t *v4 = a->s6_addr + 12;

	if (IN6_IS_ADDR_V4MAPPED(a))
		return !v4[0] || v4[0] == 127 || v4[0] >= 224 ||
		       (v4[0] == 169 && v4[1] == 254);
	return IN6_IS_ADDR_UNSPECIFIED(a) || IN6_IS_ADDR_LOOPBACK(a) ||
	       IN6_IS_ADDR_V4COMPAT(a) || IN6_IS_ADDR_LINKLOCAL(a) ||
	       IN6_IS_ADDR_MULTICAST(a);
}

bool net_itself(const struct client *c, const struct sockaddr_in6 *to)
{
	struct sockaddr_in6 a = *to;
	bool own;
	int fd;

	if (net_inside(&a.sin6_addr))
		return true;
	if (ntohs(a.sin6_port) != c->port)
		return false;
	/* only an address of this machine can be bound */
	a.sin6_port = 0;
	fd = net_socket(SOCK_DGRAM);
	own = fd < 0 || !bind(fd, (void *)&a, sizeof(a));
	if (fd >= 0)
		close(fd);
	return own;
}

/* A socket bound to at, or -errno. It is an address of someone else: the server
 * says which, and must not get to speak for this machine, or to hear what is
 * sent to a program of it.
 */
static int helper_bind(const struct sockaddr_in6 *at)
{
	int fd, on = 1, error;

	if (net_inside(&at->sin6_addr))
		return -EACCES;
	fd = net_socket(SOCK_DGRAM);
	if (fd < 0)
		return -errno;
	/* another proxy may answer from the same address, and allows it too */
	net_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, 1);
	if (!bind(fd, (const void *)at, sizeof(*at)) ||
	    errno != EADDRNOTAVAIL) {
		close(fd);
		return -EACCES;
	}
	/* this one is for IPv4 too: both are the same bit */
	if (!setsockopt(fd, IPPROTO_IPV6, IPV6_TRANSPARENT, &on, sizeof(on)) &&
	    !bind(fd, (const void *)at, sizeof(*at)))
		return fd;
	error = errno;
	close(fd);
	return -error;
}

/* a descriptor that goes over a socket */
struct passed {
	char buf[CMSG_SPACE(sizeof(int))];
} __aligned(alignof(struct cmsghdr));

static void helper_run(int ask)
{
	struct sockaddr_in6 at;
	int fd;

	confine_helper();
	while (read(ask, &at, sizeof(at)) == sizeof(at)) {
		struct passed passed = {};
		struct iovec v = { &fd, sizeof(fd) };
		struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1 };
		struct cmsghdr *c;

		fd = helper_bind(&at);
		if (fd >= 0) {
			m.msg_control = passed.buf;
			m.msg_controllen = sizeof(passed.buf);
			c = CMSG_FIRSTHDR(&m);
			c->cmsg_level = SOL_SOCKET;
			c->cmsg_type = SCM_RIGHTS;
			c->cmsg_len = CMSG_LEN(sizeof(int));
			memcpy(CMSG_DATA(c), &fd, sizeof(fd));
		}
		if (sendmsg(ask, &m, MSG_NOSIGNAL) < 0)
			break;
		if (fd >= 0)
			close(fd);
	}
	_exit(0);
}

void helper_start(void)
{
	int pair[2];
	pid_t pid;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
		die("socketpair: %s", strerror(errno));
	pid = fork();
	if (pid < 0)
		die("fork: %s", strerror(errno));
	if (!pid) {
		close(pair[0]);
		signal(SIGTERM, SIG_IGN); /* it ends when the other does */
		signal(SIGINT, SIG_IGN);
		helper_run(pair[1]);
	}
	close(pair[1]);
	helper = pair[0];
}

/* It answers at once: neither call of helper_bind() waits. */
int helper_socket(const struct sockaddr_in6 *at)
{
	struct passed passed;
	int fd;
	struct iovec v = { &fd, sizeof(fd) };
	struct msghdr m = { .msg_iov = &v,
			    .msg_iovlen = 1,
			    .msg_control = passed.buf,
			    .msg_controllen = sizeof(passed.buf) };
	struct cmsghdr *c;

	if (send(helper, at, sizeof(*at), MSG_NOSIGNAL) != sizeof(*at) ||
	    recvmsg(helper, &m, MSG_CMSG_CLOEXEC) != sizeof(fd))
		die("the helper has gone");
	if (fd < 0) {
		errno = -fd;
		return -1;
	}
	c = CMSG_FIRSTHDR(&m);
	if (!c || c->cmsg_type != SCM_RIGHTS) {
		/* no descriptor was left for it here */
		errno = EMFILE;
		return -1;
	}
	memcpy(&fd, CMSG_DATA(c), sizeof(fd));
	return fd;
}
