// SPDX-License-Identifier: GPL-2.0-only
#include <string.h>
#include <bpf/bpf.h>
#include "lru.h"

struct nh_key lru_key;

/* The kernel copies an entry that may go to another key under its hands, as
 * it may under a program's.
 */
bool lru_read(int fd, const void *key, __u32 nkey, void *copy, __u32 nvalue)
{
	__u64 csum;
	int i;

	for (i = 0; i < 2; i++) {
		if (bpf_map_lookup_elem(fd, key, copy))
			return false;
		memcpy(&csum, (char *)copy + nvalue, sizeof(csum));
		if (nh(&lru_key, key, nkey, copy, nvalue) == csum)
			return true;
	}
	return false;
}
