/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What sparse reads before each file, see test/style/check.py: the words of C23 that
 * it does not have, and htons() and the like with the types of the kernel, so
 * that it can tell the two byte orders apart. The headers of glibc and libbpf do
 * not say which one they mean.
 */
#ifdef __CHECKER__
#define _GNU_SOURCE
#define bool _Bool
#define true 1
#define false 0
#define static_assert _Static_assert
#define alignof _Alignof
#define __builtin_assume_aligned(p, align) ((void)(align), (p))

#include <linux/types.h>

static inline __be16 sparse_htons(__u16 x)
{
	return (__attribute__((force)) __be16)__builtin_bswap16(x);
}

static inline __u16 sparse_ntohs(__be16 x)
{
	return __builtin_bswap16((__attribute__((force)) __u16)x);
}

static inline __be32 sparse_htonl(__u32 x)
{
	return (__attribute__((force)) __be32)__builtin_bswap32(x);
}

static inline __u32 sparse_ntohl(__be32 x)
{
	return __builtin_bswap32((__attribute__((force)) __u32)x);
}

#ifdef __bpf__
#include <bpf/bpf_endian.h>
#undef bpf_htons
#undef bpf_ntohs
#undef bpf_htonl
#undef bpf_ntohl
#define bpf_htons sparse_htons
#define bpf_ntohs sparse_ntohs
#define bpf_htonl sparse_htonl
#define bpf_ntohl sparse_ntohl
#elif !defined(__ANDROID__)
/* "enum name : int64_t" is C23 */
#include <systemd/sd-bus-protocol.h>
#undef _SD_ENUM_TYPE_S64
#define _SD_ENUM_TYPE_S64(id) id
#endif
#endif
