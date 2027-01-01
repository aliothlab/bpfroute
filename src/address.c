// SPDX-License-Identifier: GPL-2.0-or-later
/* Address parsing and formatting, see address.h. */
#include <stdio.h>
#include <arpa/inet.h>
#include "address.h"

bool is_v4(const struct ip *ip)
{
	return !ip->a[0] && !ip->a[1] && ip->a[2] == MAPPED;
}

bool is_zero(const struct ip *ip)
{
	return !ip->a[0] && !ip->a[1] && !ip->a[2] && !ip->a[3];
}

bool is_link_local(const struct ip *ip)
{
	return is_v4(ip) ? ntohl(ip->a[3]) >> 16 == 0xa9fe :
			   ntohl(ip->a[0]) >> 22 == 0x3fa;
}

int ip_family(const struct ip *ip)
{
	return is_v4(ip) ? AF_INET : AF_INET6;
}

bool ip_parse(const char *s, struct ip *ip)
{
	struct in_addr v4;

	if (inet_pton(AF_INET, s, &v4) == 1) {
		*ip = (struct ip){ { 0, 0, MAPPED, v4.s_addr } };
		return true;
	}
	return inet_pton(AF_INET6, s, ip) == 1;
}

const char *ip_text(char text[INET6_ADDRSTRLEN], const struct ip *ip)
{
	return is_v4(ip) ?
		       inet_ntop(AF_INET, &ip->a[3], text, INET6_ADDRSTRLEN) :
		       inet_ntop(AF_INET6, ip->a, text, INET6_ADDRSTRLEN);
}

const char *endpoint_text(char text[ENDPOINT_TEXT], const struct ip *ip,
			  __be16 port)
{
	char s[INET6_ADDRSTRLEN];

	snprintf(text, ENDPOINT_TEXT, is_v4(ip) ? "%s:%u" : "[%s]:%u",
		 ip_text(s, ip), ntohs(port));
	return text;
}

const char *ip_str(const struct ip *ip)
{
	static char buf[INET6_ADDRSTRLEN];

	return ip_text(buf, ip);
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
