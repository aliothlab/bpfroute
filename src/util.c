// SPDX-License-Identifier: GPL-2.0-or-later
/* What is said of addresses in more than one file. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "daemon.h"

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
