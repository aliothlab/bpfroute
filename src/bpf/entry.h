/* SPDX-License-Identifier: GPL-2.0-only */
/* Reading what other programs write. An entry of a hash table goes to another
 * key as soon as its own is replaced or removed, while a program may still be
 * reading it: kernel/bpf/hashtab.c, htab_lru_map_update_elem() and
 * alloc_htab_elem().
 *
 * What the kernel does keep to: an entry is written only while no lookup can
 * find it. So every value has an id that no other write ever had, and is taken
 * for whole only if the same entry was found before the copy and after it,
 * with the same id. A write that began before the first of the two lookups
 * around the copy was over by then, as the entry was found; one that began
 * between them has changed the id before the entry is found again. x86 does
 * not reorder loads; elsewhere this would need read barriers.
 *
 * A lookup compares keys that may be half written as well. So the value says
 * once more what key it is of, and that is compared as a part of what is whole.
 *
 * While a key is given another entry a lookup may find neither. So whoever found
 * none adds one only if there still is none, and what is replaced is stale.
 */
#ifndef BPF_ENTRY_H
#define BPF_ENTRY_H

#include "kernel.h"
#include "maps.h"
#include "stats.h"

/* How often to look again. An entry is lost to a reader only if it is replaced
 * this often while a few instructions run.
 */
#define ENTRY_TRIES 4

static __always_inline __u64 entry_id_at(const void *entry, __u32 at)
{
	return *(const volatile __u64 *)(entry + at);
}

static __always_inline bool same_key(const __u32 *a, const __u32 *b, __u32 size)
{
	__u32 differ = 0, i;

	for (i = 0; i < size / sizeof(*a); i++) {
		differ |= a[i] ^ b[i];
		/* word by word: the stack has no room for both of them */
		barrier_var(differ);
	}
	return !differ;
}

/* What is returned is the entry itself, for what is changed in place. */
static __always_inline void *entry_copy(void *map, const void *key,
					__u32 key_size, __u32 key_at,
					void *copy, __u32 size, __u32 id_at)
{
	void *before, *entry, *after;
	bool same;
	__u64 id;
	int i;

#pragma clang loop unroll(full)
	for (i = 0; i < ENTRY_TRIES; i++) {
		before = bpf_map_lookup_elem(map, key);
		if (!before)
			return NULL;
		id = entry_id_at(before, id_at);
		entry = bpf_map_lookup_elem(map, key);
		if (!entry)
			return NULL;
		copy_aligned(copy, entry, size, 8);
		same = same_key(entry + key_at, key, key_size);
		barrier();
		after = bpf_map_lookup_elem(map, key);
		if (!after)
			return NULL;
		if (before == entry && entry == after && same &&
		    entry_id_at(copy, id_at) == id &&
		    entry_id_at(after, id_at) == id)
			return after;
		count(STAT_ENTRY_REUSED);
	}
	return NULL;
}

/* value: the type of the map's values, an ENTRY() */
#define entry_read_as(value, map, key_, copy)                                  \
	((typeof(copy))entry_copy(map, key_, sizeof(*(key_)),                  \
				  offsetof(value, key), copy, sizeof(*(copy)), \
				  offsetof(typeof(*(copy)), id)))
#define entry_read(map, key, copy) \
	entry_read_as(typeof(*(map)->value), map, key, copy)

static __always_inline __u64 entry_new_id(void)
{
	__u32 zero = 0;
	__u64 *last = bpf_map_lookup_elem(&entry_ids, &zero);

	return last ? __sync_fetch_and_add(last, 1) + 1 : 0;
}

static __always_inline void entry_put(void *map, const void *key,
				      const void *value, __u64 flags)
{
	long err = bpf_map_update_elem(map, key, value, flags);

	if (err && err != -EEXIST)
		count(STAT_INSERT_FAILED);
}

/* what is noted has its id already */
#define entry_put_as(value, map, key_, noted, flags)    \
	({                                              \
		value __e;                              \
                                                        \
		__builtin_memset(&__e, 0, sizeof(__e)); \
		__e.data = *(noted);                    \
		__e.key = *(key_);                      \
		entry_put(map, key_, &__e, flags);      \
	})

/* flags may leave a key that is there as it is */
#define entry_write(map, key, noted, flags)                                \
	({                                                                 \
		typeof(noted) __v = (noted);                               \
		__v->id = entry_new_id();                                  \
		entry_put_as(typeof(*(map)->value), map, key, __v, flags); \
	})

#endif
