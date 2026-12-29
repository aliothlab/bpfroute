/* SPDX-License-Identifier: GPL-2.0-or-later */
/* <netinet/in.h> for sparse: the same structures out of the headers of the
 * kernel, which say what is in network byte order.
 */
#ifndef SPARSE_NETINET_IN_H
#define SPARSE_NETINET_IN_H
#ifdef __CHECKER__

#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ipv6.h>
#include <linux/types.h>

typedef __be16 in_port_t;
typedef __be32 in_addr_t;

#define INET_ADDRSTRLEN 16
#define INET6_ADDRSTRLEN 46

#define htons sparse_htons
#define ntohs sparse_ntohs
#define htonl sparse_htonl
#define ntohl sparse_ntohl

extern const struct in6_addr in6addr_any, in6addr_loopback;

#define IN6_ARE_ADDR_EQUAL(a, b) (!memcmp((a), (b), sizeof(struct in6_addr)))
#define IN6_IS_ADDR_UNSPECIFIED(a) IN6_ARE_ADDR_EQUAL(a, &in6addr_any)
#define IN6_IS_ADDR_LOOPBACK(a) IN6_ARE_ADDR_EQUAL(a, &in6addr_loopback)
#define IN6_IS_ADDR_MULTICAST(a) ((a)->s6_addr[0] == 0xff)
#define IN6_IS_ADDR_LINKLOCAL(a) \
	((a)->s6_addr[0] == 0xfe && ((a)->s6_addr[1] & 0xc0) == 0x80)
#define IN6_IS_ADDR_V4MAPPED(a)                      \
	(!(a)->s6_addr32[0] && !(a)->s6_addr32[1] && \
	 (a)->s6_addr32[2] == htonl(0xffff))
#define IN6_IS_ADDR_V4COMPAT(a)                                            \
	(!(a)->s6_addr32[0] && !(a)->s6_addr32[1] && !(a)->s6_addr32[2] && \
	 ntohl((a)->s6_addr32[3]) > 1)

#endif
#endif
