// SPDX-License-Identifier: GPL-2.0-or-later
/* Maps written only by the daemon. In a BPF_MAP_TYPE_RHASH, a lookup always
 * finds an existing key, and a deleted element is not reused while a program
 * may be reading it, see kernel/bpf/hashtab.c. Values are updated in place
 * under the lock that the readers take. Values without a lock are never
 * modified.
 */
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include "publish.h"
#include "bpf/abi.h"

#define DATA_MAX 256
#define TRIES 5

/* New elements are taken from a per-CPU cache. When it is empty, the kernel
 * refills it asynchronously and returns an error first. The same happens while
 * a map is being resized, see rhashtable_insert_rehash() in lib/rhashtable.c.
 */
bool publish_update(int fd, const void *key, const void *value, __u64 flags)
{
	int i;

	for (i = 0; bpf_map_update_elem(fd, key, value, flags); i++) {
		if ((errno != ENOMEM && errno != EBUSY) || i == TRIES)
			return false;
		usleep(1000 << i);
	}
	return true;
}

bool publish_data(int fd, const void *key, const void *data, size_t size)
{
	struct {
		struct published head;
		char data[DATA_MAX];
	} value = {};

	if (size > sizeof(value.data)) {
		errno = E2BIG;
		return false;
	}
	memcpy(value.data, data, size);
	return publish_update(fd, key, &value, BPF_F_LOCK);
}

bool published_data(int fd, const void *key, void *data, size_t size)
{
	struct {
		struct published head;
		char data[DATA_MAX];
	} value;

	if (size > sizeof(value.data) ||
	    bpf_map_lookup_elem_flags(fd, key, &value, BPF_F_LOCK))
		return false;
	memcpy(data, value.data, size);
	return true;
}

bool publish_once(int fd, const void *key, const void *value)
{
	return publish_update(fd, key, value, BPF_NOEXIST);
}

/* Often called for cleanup after an error, so errno is preserved. */
void unpublish(int fd, const void *key)
{
	int err = errno;

	bpf_map_delete_elem(fd, key);
	errno = err;
}
