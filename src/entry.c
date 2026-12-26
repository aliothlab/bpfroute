// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <string.h>
#include <bpf/bpf.h>
#include "entry.h"

/* the longest value that has an id */
#define VALUE_MAX 512
#define TRIES 16

/* Only the daemon writes entries as well. None of its ids is one of the
 * programs', which count up from 1.
 */
static __u64 last_id = 1ull << 63;

__u64 entry_new_id(void)
{
	return ++last_id;
}

static __u64 id_from(const void *value, size_t at)
{
	__u64 id;

	memcpy(&id, (const char *)value + at, sizeof(id));
	return id;
}

/* A lookup from here is one and a copy at once: what the second one brings is
 * whole if all three have the same id. The key follows what is noted, as
 * ENTRY() has it.
 */
bool entry_copy(int fd, const void *key, size_t key_size, void *copy,
		size_t size, size_t id_at)
{
	char before[VALUE_MAX], value[VALUE_MAX], after[VALUE_MAX];
	int i;

	if (size + key_size > VALUE_MAX - sizeof(__u64))
		return false;
	for (i = 0; i < TRIES; i++) {
		if (bpf_map_lookup_elem(fd, key, before) ||
		    bpf_map_lookup_elem(fd, key, value) ||
		    bpf_map_lookup_elem(fd, key, after))
			return false;
		if (id_from(before, id_at) == id_from(value, id_at) &&
		    id_from(value, id_at) == id_from(after, id_at) &&
		    !memcmp(value + size, key, key_size)) {
			memcpy(copy, value, size);
			return true;
		}
	}
	return false;
}

bool entry_put(int fd, const void *key, size_t key_size, const void *noted,
	       size_t size, __u64 flags)
{
	char value[VALUE_MAX] = {};

	if (size + key_size > VALUE_MAX - sizeof(__u64)) {
		errno = E2BIG;
		return false;
	}
	memcpy(value, noted, size);
	memcpy(value + size, key, key_size);
	return !bpf_map_update_elem(fd, key, value, flags);
}
