/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Reading what the daemon alone writes, and changes in place: the lock makes the
 * copy one piece. What it never changes is read where it stands.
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
