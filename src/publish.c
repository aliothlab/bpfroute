// SPDX-License-Identifier: GPL-2.0-or-later
/* The tables that the daemon alone writes. A lookup finds a key that is there
 * whatever happens beside it, and an entry that was deleted goes to another key
 * only when no program can still be reading it: BPF_MAP_TYPE_RHASH in
 * kernel/bpf/hashtab.c. A value is changed where it stands, under the lock that
 * its readers take; one without a lock is never changed.
 */
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include "publish.h"
#include "bpf/abi.h"

#define DATA_MAX 256
#define TRIES 5

/* A new entry comes from a small reserve of this CPU. The kernel refills it when
 * it runs out, but only after it has turned somebody away. It does so as well
 * while a table is on its way to another size: rhashtable_insert_rehash() in
 * lib/rhashtable.c.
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

/* Often what follows a failure: errno stays what it was. */
void unpublish(int fd, const void *key)
{
	int err = errno;

	bpf_map_delete_elem(fd, key);
	errno = err;
}
