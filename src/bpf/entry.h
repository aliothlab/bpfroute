/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Entries created by the programs: flows, queries and fragments. Any CPU may
 * access them, and a program may be interrupted at any point.
 *
 * A deleted element is only reused for another key after all programs that may
 * hold a pointer to it have finished, see rhtab_delete_elem() in
 * kernel/bpf/hashtab.c and bpf_mem_cache_free_rcu() in kernel/bpf/memalloc.c.
 * An entry can therefore be read in place, as long as only noted.state, a
 * single word, is ever modified.
 *
 * To change anything else, the entry is deleted and a new one is added. Only
 * the program that sets NOTED_GONE may delete the key. Until then no other
 * entry can take the key, so the deletion always affects the right entry.
 */
#ifndef BPF_ENTRY_H
#define BPF_ENTRY_H

#include "kernel.h"
#include "abi.h"
#include "config.h"
#include "count.h"
#include "maps.h"

/* retries when another CPU modifies the same entry */
#define ENTRY_TRIES 3

#define FULL_TOLD_NS 10000000

static __always_inline __u32 seconds(void)
{
	return bpf_ktime_get_coarse_ns() / 1000000000;
}

static __always_inline __u64 noted_state(const struct noted *n)
{
	return READ_ONCE(n->state);
}

static __always_inline bool noted_idle(const struct noted *n, __u32 now,
				       __u32 limit)
{
	return (__s32)(now - NOTED_SEEN(noted_state(n))) > (__s32)limit;
}

/* Entries being deleted are treated as missing. */
#define noted_find(map, key)                                                  \
	({                                                                    \
		typeof((map)->value) __e = bpf_map_lookup_elem(map, key);     \
		__e && !(NOTED_BITS(noted_state(&__e->noted)) & NOTED_GONE) ? \
			__e :                                                 \
			NULL;                                                 \
	})

/* Update the time of last use, clear FLOW_SILENT and set bits. A concurrent
 * update by another CPU is sufficient. Returns the previous bits, including
 * NOTED_GONE if the entry has been deleted.
 */
static __always_inline __u32 noted_change(struct noted *n, __u32 now,
					  __u32 bits)
{
	__u64 set = (__u64)bits << 32, was = noted_state(n), found;

	if ((was & set) != set)
		was = __sync_fetch_and_or(&n->state, set);
	bits = NOTED_BITS(was);
	if (NOTED_SEEN(was) != now) {
		was |= set;
		found = __sync_val_compare_and_swap(
			&n->state, was,
			NOTED_STATE(NOTED_BITS(was) & ~FLOW_SILENT, now));
		bits |= NOTED_BITS(found) & NOTED_GONE;
	}
	return bits;
}

/* Delete the entry if its state is unchanged. */
static __always_inline bool noted_remove(void *map, const void *key,
					 struct noted *n, __u64 was)
{
	if (NOTED_BITS(was) & NOTED_GONE ||
	    __sync_val_compare_and_swap(&n->state, was,
					was | (__u64)NOTED_GONE << 32) != was)
		return false;
	bpf_map_delete_elem(map, key);
	return true;
}

/* The work is stored in a word and the ring buffer only wakes the daemon. If
 * the ring buffer is full, the daemon has not read it yet and will check the
 * word afterwards.
 */
static __always_inline void wake(__u32 what)
{
	__sync_fetch_and_or(&wanted, what);
	bpf_ringbuf_output(&wakeups, &what, sizeof(what), 0);
}

/* Rate limited: the daemon starts evicting on the first notification. */
static __noinline __maybe_unused int tell_full(void)
{
	__u64 now = bpf_ktime_get_ns();

	if (now - full_told < FULL_TOLD_NS)
		return 0;
	full_told = now;
	wake(WAKE_FULL);
	return 0;
}

/* Add an entry. Existing entries are not replaced. */
static __always_inline long noted_add(void *map, const void *key,
				      const void *value)
{
	long err = bpf_map_update_elem(map, key, value, BPF_NOEXIST);

	if (err && err != -EEXIST) {
		count(STAT_INSERT_FAILED);
		if (err == -E2BIG)
			tell_full();
	}
	return err;
}

#endif
