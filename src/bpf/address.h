/* SPDX-License-Identifier: GPL-2.0-or-later */
/* IPv4 and IPv6 addresses in one form: IPv4 as IPv4-mapped IPv6. */
#ifndef BPF_ADDRESS_H
#define BPF_ADDRESS_H

#include "kernel.h"
#include "abi.h"

#define MAPPED bpf_htonl(0xffff)

static __always_inline void map4(struct ip *ip, __be32 v4)
{
	ip->a[0] = 0;
	ip->a[1] = 0;
	ip->a[2] = MAPPED;
	ip->a[3] = v4;
}

static __always_inline bool is_v4(const struct ip *ip)
{
	return !ip->a[0] && !ip->a[1] && ip->a[2] == MAPPED;
}

static __always_inline bool is_zero(const struct ip *ip)
{
	return !ip->a[0] && !ip->a[1] && !ip->a[2] && !ip->a[3];
}

static __always_inline bool same_ip(const struct ip *a, const struct ip *b)
{
	return a->a[0] == b->a[0] && a->a[1] == b->a[1] && a->a[2] == b->a[2] &&
	       a->a[3] == b->a[3];
}

static __always_inline bool same_addr(const struct endpoint *a,
				      const struct endpoint *b)
{
	return same_ip(&a->ip, &b->ip) && a->port == b->port;
}

static __always_inline void copy6(struct ip *ip, const __u32 *v6)
{
	ip->a[0] = v6[0];
	ip->a[1] = v6[1];
	ip->a[2] = v6[2];
	ip->a[3] = v6[3];
}

static __always_inline bool loopback(const struct ip *ip)
{
	if (is_v4(ip))
		return (bpf_ntohl(ip->a[3]) >> 24) == 127;
	return !ip->a[0] && !ip->a[1] && !ip->a[2] && ip->a[3] == bpf_htonl(1);
}

static __always_inline void set_loopback(struct ip *ip)
{
	if (is_v4(ip)) {
		ip->a[3] = bpf_htonl(0x7f000001);
	} else {
		ip->a[0] = 0;
		ip->a[1] = 0;
		ip->a[2] = 0;
		ip->a[3] = bpf_htonl(1);
	}
}

#endif
