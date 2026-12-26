/* SPDX-License-Identifier: GPL-2.0-only */
/* Reading what the daemon alone writes: see ../publish.c. A key that stays has
 * the same entry for as long, so every lookup finds it; the lock keeps the copy
 * of one piece; and no program that has found an entry is still running when
 * the entry goes to another key.
 */
#ifndef BPF_PUBLISH_H
#define BPF_PUBLISH_H

#include "kernel.h"
#include "maps.h"

static __always_inline bool published_copy(void *map, const void *key,
					   void *copy, __u32 size)
{
	struct published *entry = bpf_map_lookup_elem(map, key);

	if (!entry)
		return false;
	bpf_spin_lock(&entry->lock);
	copy_aligned(copy, entry + 1, size, 4);
	bpf_spin_unlock(&entry->lock);
	return true;
}

/* copy: the type of what was published, or of what that begins with */
#define published(map, key, copy) \
	published_copy(map, key, copy, sizeof(*(copy)))

#endif
