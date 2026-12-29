/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What src/bpf/ takes for granted and Linux 6.6 does not have. This comes
 * before any of it, so that nothing there has to know.
 */
#ifndef OLDER_H
#define OLDER_H

#include <linux/bpf.h>
/* the headers of the NDK have another name for this one */
#define __kernel_udphdr udphdr

/* since Linux 7.2 */
#define BPF_MAP_TYPE_RHASH BPF_MAP_TYPE_HASH

/* These headers of the NDK define __always_inline without inline, and
 * bpf_helpers.h puts it right.
 */
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include "../../src/bpf/abi.h"

/* The lock of a value is looked for among the members of the value alone. The
 * layout is that of src/bpf/abi.h.
 */
#undef PUBLISHED
#define PUBLISHED(type)                    \
	struct {                           \
		struct bpf_spin_lock lock; \
		__u32 pad;                 \
		type data;                 \
	}

#include "../../src/bpf/maps.h" /* IWYU pragma: keep */

/* A function that is not static is checked by itself, and __arg_nonnull says
 * nothing there. A static one is checked with what it is called with.
 */
#undef __weak
#define __weak static
#include "../../src/bpf/packet.h" /* IWYU pragma: keep */
#undef __weak
#define __weak __attribute__((weak))

/* bpf_csum_diff() takes this much at once, and an error of ICMP may have more.
 */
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
		/* or the compiler folds this into what the verifier cannot
		 * follow
		 */
		barrier_var(left);
	}
	if (left > CSUM_MOST)
		return -E2BIG;
	return bpf_csum_diff(from, from_size, to, left, sum);
}

#define bpf_csum_diff csum_diff

/* An entry of BPF_MAP_TYPE_HASH that was deleted can be another key's at once,
 * while a program still reads it. So who has copied one looks whether it is
 * still the one of this key: only then the copy is. This takes the place of
 * src/bpf/publish.h.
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

/* how this kernel was built */
extern int CONFIG_HZ __kconfig;

#define published(map, key, copy) \
	published_copy(map, key, copy, sizeof(*(copy)))

#endif
