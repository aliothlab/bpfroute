/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Read values that the daemon updates in place. The lock makes the copy
 * consistent. Values that never change are read directly.
 */
#ifndef BPF_PUBLISH_H
#define BPF_PUBLISH_H

#include "kernel.h"
#include "abi.h"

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

/* copy: a pointer to the published type or to a prefix of it */
#define published(map, key, copy) \
	published_copy(map, key, copy, sizeof(*(copy)))

#endif
