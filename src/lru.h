/* SPDX-License-Identifier: GPL-2.0-only */
/* Reading and writing the LRU tables from user space: see bpf/nh.h. */
#ifndef LRU_H
#define LRU_H

#include <stdbool.h>
#include <stddef.h>
#include "bpf/abi.h"

extern struct nh_key lru_key;

bool lru_read(int fd, const void *key, __u32 nkey, void *copy, __u32 nvalue);

/* whether there is an entry, copied to *copy */
#define lru_lookup(fd, key, copy)               \
	lru_read(fd, key, sizeof(*(key)), copy, \
		 offsetof(__typeof__(*(copy)), csum))

#define lru_update(fd, key, value, flags)                          \
	({                                                         \
		__typeof__(value) __v = (value);                   \
		__v->csum = nh(&lru_key, key, sizeof(*(key)), __v, \
			       offsetof(__typeof__(*__v), csum));  \
		bpf_map_update_elem(fd, key, __v, flags);          \
	})

#endif
