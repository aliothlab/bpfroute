/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Replacements for features that src/bpf/ uses and Linux 6.6 does not have.
 * Included before all other headers, so that the sources do not have to be
 * changed.
 */
#ifndef OLDER_H
#define OLDER_H

#include <linux/bpf.h>
/* name of the structure in the headers of the NDK */
#define __kernel_udphdr udphdr

/* since Linux 7.2 */
#define BPF_MAP_TYPE_RHASH BPF_MAP_TYPE_HASH

/* These headers define __always_inline without inline, which bpf_helpers.h
 * corrects.
 */
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include "../../src/bpf/abi.h"

/* The verifier only finds a lock that is a direct member of the value. The
 * layout is the same as in src/bpf/abi.h.
 */
#undef PUBLISHED
#define PUBLISHED(type)                    \
	struct {                           \
		struct bpf_spin_lock lock; \
		__u32 pad;                 \
		type data;                 \
	}

#include "../../src/bpf/maps.h" /* IWYU pragma: keep */

/* Linux 6.6 does not support __arg_nonnull for global functions. Static
 * functions are verified with the actual arguments.
 */
#undef __weak
#define __weak static
#include "../../src/bpf/packet.h" /* IWYU pragma: keep */
#undef __weak
#define __weak __attribute__((weak))

/* Maximum size for bpf_csum_diff(). ICMP errors may be larger. */
#define CSUM_MOST 512

static __always_inline __s64 csum_diff(__be32 *from, __u32 from_size,
				       __be32 *to, __u32 to_size, __u32 seed)
{
	__u64 left = to_size;
	__s64 sum = seed;
	int i;

	for (i = 0; i < 2 && left > CSUM_MOST; i++) {
		sum = bpf_csum_diff(NULL, 0, to, CSUM_MOST, sum);
		if (sum < 0)
			return sum;
		to = (void *)to + CSUM_MOST;
		left -= CSUM_MOST;
		/* prevents an optimization that the verifier does not accept */
		barrier_var(left);
	}
	if (left > CSUM_MOST)
		return -E2BIG;
	return bpf_csum_diff(from, from_size, to, left, sum);
}

#define bpf_csum_diff csum_diff

/* A deleted entry of BPF_MAP_TYPE_HASH may be reused for another key while it
 * is still being read. After copying a value, check that the entry still
 * belongs to the key. Replaces src/bpf/publish.h.
 */
#define BPF_PUBLISH_H

static __always_inline bool published_copy(void *map, const void *key,
					   void *copy, __u32 size)
{
	struct published *entry = bpf_map_lookup_elem(map, key);

	if (!entry)
		return false;
	bpf_spin_lock(&entry->lock);
	copy_aligned(copy, entry + 1, size, 4);
	bpf_spin_unlock(&entry->lock);
	return bpf_map_lookup_elem(map, key) == entry;
}

/* kernel configuration */
extern int CONFIG_HZ __kconfig;

#define published(map, key, copy) \
	published_copy(map, key, copy, sizeof(*(copy)))

#endif
