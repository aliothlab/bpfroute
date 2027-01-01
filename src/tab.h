/* SPDX-License-Identifier: GPL-2.0-or-later */
/* A hash table of fixed size. When it is full, a new entry replaces one of the
 * oldest.
 */
#ifndef TAB_H
#define TAB_H

#include <stddef.h>
#include <stdint.h>

/* head and next are offset by one, 0 marks the end */
struct tab {
	unsigned int nb, cap, clock;
	size_t ks, vs;
	int *head, *next;
	uint8_t *used, *keys, *vals;
};

/* ks, vs: size of a key and of a value */
void tab_init(struct tab *t, unsigned int cap, size_t ks, size_t vs);
void *tab_get(const struct tab *t, const void *k);
/* Returns the zeroed value of a new entry, or of the existing one. */
void *tab_put(struct tab *t, const void *k);
void tab_del(struct tab *t, const void *k);
/* entry that tab_put() would replace for a new key, or -1 */
int tab_victim(const struct tab *t);
/* entry i, if used[i] is set */
void *tab_key(const struct tab *t, unsigned int i);
void *tab_val(const struct tab *t, unsigned int i);

#endif
