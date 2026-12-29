/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Reading whole maps. */
#ifndef ENTRY_H
#define ENTRY_H

#include <stdbool.h>
#include <stddef.h>

/* Read a value that starts with struct noted. Returns false if there is none.
 */
bool noted_read(int fd, const void *key, void *value);

/* Read and delete it. */
bool noted_take(int fd, const void *key, void *value);

/* Call each for every entry. An entry may be visited twice, and entries may be
 * missed while the map is resized, see rhashtable_next_key() in
 * lib/rhashtable.c. each must not delete entries. Returns false on error, or if
 * the map changes too quickly.
 */
bool entries_each(int fd, size_t key_size, size_t value_size,
		  void (*each)(void *ctx, const void *key, const void *value),
		  void *ctx);

#endif
