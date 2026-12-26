/* SPDX-License-Identifier: GPL-2.0-only */
/* The same from user space: see bpf/entry.h. */
#ifndef ENTRY_H
#define ENTRY_H

#include <stdbool.h>
#include <stddef.h>
#include "bpf/abi.h"

bool entry_copy(int fd, const void *key, size_t key_size, void *copy,
		size_t size, size_t id_at);
bool entry_put(int fd, const void *key, size_t key_size, const void *noted,
	       size_t size, __u64 flags);
__u64 entry_new_id(void);

/* whether there is an entry, copied to *copy */
#define entry_read(fd, key, copy)                                  \
	entry_copy(fd, key, sizeof(*(key)), copy, sizeof(*(copy)), \
		   offsetof(__typeof__(*(copy)), id))

#define entry_write(fd, key, noted, flags)                                    \
	({                                                                    \
		__typeof__(noted) __v = (noted);                              \
		__v->id = entry_new_id();                                     \
		entry_put(fd, key, sizeof(*(key)), __v, sizeof(*__v), flags); \
	})

#endif
