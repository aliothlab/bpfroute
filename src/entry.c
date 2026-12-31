// SPDX-License-Identifier: GPL-2.0-or-later
#include <errno.h>
#include <stdlib.h>
#include <bpf/bpf.h>
#include "entry.h"
#include "bpf/abi.h"

#define BATCH 256
#define KEY_MAX 512
#define TRIES 16

static bool is_there(const struct noted *n)
{
	return !(NOTED_BITS(n->state) & NOTED_GONE);
}

bool noted_read(int fd, const void *key, void *value)
{
	return !bpf_map_lookup_elem(fd, key, value) && is_there(value);
}

bool noted_take(int fd, const void *key, void *value)
{
	return !bpf_map_lookup_and_delete_elem(fd, key, value) &&
	       is_there(value);
}

/* bpf_map_get_next_key() continues after the previous key. If that has been
 * deleted, iteration starts from the beginning.
 */
bool entries_each(int fd, size_t key_size, size_t value_size,
		  void (*each)(void *ctx, const void *key, const void *value),
		  void *ctx)
{
	char *keys = malloc(BATCH * key_size), at[KEY_MAX];
	char *values = malloc(BATCH * value_size);
	bool more = false;
	int tries = 0, err = ENOMEM;
	__u32 i, n;

	while (keys && values && key_size <= sizeof(at)) {
		n = BATCH;
		err = bpf_map_lookup_batch(fd, more ? at : NULL, at, keys,
					   values, &n, NULL) ?
			      errno :
			      0;
		if (err == EAGAIN && ++tries < TRIES) {
			more = false;
			continue;
		}
		if (err && err != ENOENT)
			break;
		for (i = 0; i < n; i++)
			each(ctx, keys + i * key_size, values + i * value_size);
		if (err)
			break;
		more = true;
	}
	free(keys);
	free(values);
	errno = err;
	return err == ENOENT;
}
