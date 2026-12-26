/* SPDX-License-Identifier: GPL-2.0-only */
/* Reading and writing the LRU tables: see nh.h. */
#ifndef BPF_LRU_H
#define BPF_LRU_H

#include "kernel.h"
#include "nh.h"

extern struct nh_key lru_key;

/* The new entry of a key is linked before the old one goes, so one that was
 * replaced under the reader is found by looking again. What is returned is
 * the entry itself, for what is changed in place.
 */
static __always_inline void *lru_read(void *map, const void *key, __u32 nkey,
				      void *copy, __u32 size, __u32 nvalue)
{
	void *entry;
	int i;

	for (i = 0; i < 2; i++) {
		entry = bpf_map_lookup_elem(map, key);
		if (!entry)
			return NULL;
		__builtin_memcpy(copy, entry, size);
		barrier();
		if (nh(&lru_key, key, nkey, copy, nvalue) ==
		    *(__u64 *)(copy + nvalue))
			return entry;
	}
	return NULL;
}

#define lru_lookup(map, key, copy)                              \
	((typeof(copy))lru_read(map, key, sizeof(*(key)), copy, \
				sizeof(*(copy)),                \
				offsetof(typeof(*(copy)), csum)))

#define lru_update(map, key, value, flags)                         \
	({                                                         \
		typeof(value) __v = (value);                       \
		__v->csum = nh(&lru_key, key, sizeof(*(key)), __v, \
			       offsetof(typeof(*__v), csum));      \
		bpf_map_update_elem(map, key, __v, flags);         \
	})

#endif
