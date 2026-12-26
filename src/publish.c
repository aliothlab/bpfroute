// SPDX-License-Identifier: GPL-2.0-only
/* The tables that the daemon alone writes, so that the programs always find
 * what stands there and never anything else.
 *
 * A lookup that runs beside bpf_map_update_elem() may find nothing where the
 * same key was before and is after: the kernel puts a new entry at the head of
 * the list, which the lookup may have passed, and takes the old one out. So a
 * key that is there is written in place, under the lock that its readers take:
 * that is what BPF_F_LOCK does, see htab_map_update_elem().
 *
 * An entry that was deleted goes to the next new key at once, while a program
 * may still be reading it. So nothing is added after a deletion until every
 * program that was running has ended. A change to a map of maps waits for just
 * that: maybe_wait_bpf_programs() in kernel/bpf/syscall.c.
 */
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include "log.h"
#include "publish.h"

#define DATA_MAX 512

static bool deleted;

static void wait_for_programs(void)
{
	static int outer = -1, inner = -1;

	if (outer < 0) {
		LIBBPF_OPTS(bpf_map_create_opts, opts);

		inner = bpf_map_create(BPF_MAP_TYPE_ARRAY, NULL, sizeof(__u32),
				       sizeof(__u32), 1, NULL);
		opts.inner_map_fd = inner;
		outer = inner < 0 ? -1 :
				    bpf_map_create(BPF_MAP_TYPE_ARRAY_OF_MAPS,
						   NULL, sizeof(__u32),
						   sizeof(__u32), 1, &opts);
	}
	if (outer < 0 ||
	    bpf_map_update_elem(outer, &(__u32){ 0 }, &inner, BPF_ANY))
		die("map of maps: %s", strerror(errno));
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
	if (deleted) {
		if (!bpf_map_update_elem(fd, key, &value,
					 BPF_F_LOCK | BPF_EXIST))
			return true;
		wait_for_programs();
		deleted = false;
	}
	return !bpf_map_update_elem(fd, key, &value, BPF_F_LOCK);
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

void unpublish(int fd, const void *key)
{
	bpf_map_delete_elem(fd, key);
	deleted = true;
}
