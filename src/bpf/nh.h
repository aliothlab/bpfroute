/* SPDX-License-Identifier: GPL-2.0-only */
/* An entry of an LRU table goes to another key as soon as its own is replaced
 * or removed, while a program may still be reading it: kernel/bpf/hashtab.c,
 * htab_lru_map_update_elem(). So every value there carries a checksum over its
 * key and over what was noted, and whoever reads it copies it first and then
 * compares.
 *
 * The sum is NH with a secret key, as in lib/crypto/nh.c: two entries that
 * differ have the same one with a probability of 2^-32, whoever chose them.
 */
#ifndef NH_H
#define NH_H

#include <linux/types.h>

/* as many words as the longest key with its value */
#define NH_WORDS 22

struct nh_key {
	__u32 k[NH_WORDS];
};

typedef __u32 __attribute__((may_alias)) nh_word;

static inline __attribute__((always_inline)) __u32 nh_at(const nh_word *a,
							 __u32 na,
							 const nh_word *b,
							 __u32 nb, __u32 i)
{
	return i < na ? a[i] : i < na + nb ? b[i - na] : 0;
}

/* The lengths are bytes, a multiple of four. */
static inline __attribute__((always_inline)) __u64 nh(const struct nh_key *key,
						      const void *a, __u32 na,
						      const void *b, __u32 nb)
{
	__u64 sum = 0;
	__u32 i;

	for (i = 0; i < (na + nb) / 4; i += 2)
		sum += (__u64)(nh_at(a, na / 4, b, nb / 4, i) + key->k[i]) *
		       (nh_at(a, na / 4, b, nb / 4, i + 1) + key->k[i + 1]);
	return sum;
}

#endif
