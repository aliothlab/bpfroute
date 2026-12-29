/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the programs note: of a flow, of a query, of the first fragment of a
 * packet. Any CPU may do so, and a program may be interrupted anywhere.
 *
 * An entry that was deleted is given to another key only when no program that
 * may have found it is still running: kernel/bpf/hashtab.c, rhtab_delete_elem(),
 * and kernel/bpf/memalloc.c, bpf_mem_cache_free_rcu(). So what a lookup finds is
 * what was noted for that key for as long as the program runs, and it is read
 * where it is. That needs nothing to be written there but noted.state, a word.
 *
 * What is to be something else goes, and another entry comes. Whoever sets
 * NOTED_GONE deletes the key, and nobody else does: until then no other entry can
 * have the key, so it is this one that is deleted.
 */
#ifndef BPF_ENTRY_H
#define BPF_ENTRY_H

#include "kernel.h"
#include "abi.h"
#include "config.h"
#include "count.h"
#include "maps.h"

/* how often to try again what another CPU is changing */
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

/* An entry that is being deleted is none. */
#define noted_find(map, key)                                                  \
	({                                                                    \
		typeof((map)->value) __e = bpf_map_lookup_elem(map, key);     \
		__e && !(NOTED_BITS(noted_state(&__e->noted)) & NOTED_GONE) ? \
			__e :                                                 \
			NULL;                                                 \
	})

/* The entry was of use now, so it is not silent, and bits hold as well. If another
 * CPU says so at the same time, that will do. What is returned are the bits
 * before, and NOTED_GONE if it is too late.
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

/* Takes the entry out if it still has this state. */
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

/* What is wanted is kept in the word and the ring only wakes the daemon: when it
 * has no room, the daemon has not read it yet, and looks at the word after that.
 */
static __always_inline void wake(__u32 what)
{
	__sync_fetch_and_or(&wanted, what);
	bpf_ringbuf_output(&wakeups, &what, sizeof(what), 0);
}

/* The daemon makes room as soon as it hears of it, and it need not hear of every
 * packet that finds none.
 */
static __noinline __maybe_unused int tell_full(void)
{
	__u64 now = bpf_ktime_get_ns();

	if (now - full_told < FULL_TOLD_NS)
		return 0;
	full_told = now;
	wake(WAKE_FULL);
	return 0;
}

/* Adds an entry; it never takes the place of one. */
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
