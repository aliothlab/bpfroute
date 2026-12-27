/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Reading a whole table from user space. */
#ifndef ENTRY_H
#define ENTRY_H

#include <stdbool.h>
#include <stddef.h>
#include "bpf/abi.h"

/* A value that begins with struct noted; false if there is none for the key. */
bool noted_read(int fd, const void *key, void *value);

/* The same, and it is there no more. */
bool noted_take(int fd, const void *key, void *value);

/* Every entry is passed to each, one may be twice. While the table grows or
 * shrinks some are missed: lib/rhashtable.c, rhashtable_next_key(). So each may
 * not delete any. False if the table changes faster than it can be read, or
 * cannot be.
 */
bool entries_each(int fd, size_t key_size, size_t value_size,
		  void (*each)(void *ctx, const void *key, const void *value),
		  void *ctx);

#endif
