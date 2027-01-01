/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Arrays that grow when elements are added. */
#ifndef ARRAY_H
#define ARRAY_H

#include <stddef.h>
#include <stdlib.h>
#include "log.h"

/* Make room for an element at index n. The capacity is the next power of two,
 * so it does not have to be stored.
 */
static inline void *array_grow(void *array, size_t n, size_t size)
{
	if (n & (n - 1))
		return array;
	array = reallocarray(array, n ? 2 * n : 1, size);
	if (!array)
		log_die("out of memory");
	return array;
}

/* Returns a pointer to the new element, which is not initialised. */
#define array_push(array, n)                                          \
	({                                                            \
		(array) = array_grow((array), (n), sizeof(*(array))); \
		&(array)[(n)++];                                      \
	})

#endif
