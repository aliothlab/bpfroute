// SPDX-License-Identifier: GPL-2.0-or-later
/* The event loop of the daemon, and what is said of addresses in more than one
 * file.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/epoll.h>
#include "daemon.h"

static int epfd = -1;

time_t now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec;
}

void loop_init(void)
{
	epfd = epoll_create1(EPOLL_CLOEXEC);
	if (epfd < 0)
		die("epoll: %s", strerror(errno));
}

void loop_wait(int timeout)
{
	struct epoll_event events[16];
	int i, n = epoll_wait(epfd, events, 16, timeout);

	if (n < 0 && errno != EINTR)
		die("epoll: %s", strerror(errno));
	for (i = 0; i < n; i++) {
		struct source *src = events[i].data.ptr;

		src->ready(src);
	}
}

void loop_add(struct source *src)
{
	struct epoll_event ev = { .events = EPOLLIN, .data.ptr = src };

	if (epoll_ctl(epfd, EPOLL_CTL_ADD, src->fd, &ev))
		die("epoll: %s", strerror(errno));
}

void loop_del(struct source *src)
{
	epoll_ctl(epfd, EPOLL_CTL_DEL, src->fd, NULL);
}

bool is_v4(const struct ip *ip)
{
	return !ip->a[0] && !ip->a[1] && ip->a[2] == MAPPED;
}

bool is_zero(const struct ip *ip)
{
	return !ip->a[0] && !ip->a[1] && !ip->a[2] && !ip->a[3];
}

const char *ip_str(const struct ip *ip)
{
	static char buf[INET6_ADDRSTRLEN];

	if (is_v4(ip))
		inet_ntop(AF_INET, &ip->a[3], buf, sizeof(buf));
	else
		inet_ntop(AF_INET6, ip, buf, sizeof(buf));
	return buf;
}

const char *device_str(__u64 number)
{
	static char buf[INET6_ADDRSTRLEN + sizeof("/64")];
	const __u8 *mac = (const __u8 *)&number;
	struct ip ip = { { 0, 0, MAPPED, htonl(number) } };

	if (DEVICE_IS_V4(number))
		return ip_str(&ip);
	if (DEVICE_IS_MAC(number)) {
		snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
			 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
	} else {
		ip = (struct ip){ { htonl(number >> 32), htonl(number) } };
		snprintf(buf, sizeof(buf), "%s/64", ip_str(&ip));
	}
	return buf;
}

const char *own_proc(void)
{
	static char path[PATH_MAX];

	if (!path[0] && readlink("/proc/self/exe", path, sizeof(path) - 1) < 0)
		die("/proc/self/exe: %s", strerror(errno));
	return basename(path);
}
