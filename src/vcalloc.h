/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef VCALLOC_H
#define VCALLOC_H

#include <stddef.h>
#include <sys/mman.h>

/* An array of zeroes that stays until the process ends, or NULL. It takes no
 * memory where nothing was written yet: calloc() gives no such promise, for it
 * clears what it takes from the heap.
 */
static inline void *vcalloc(size_t n, size_t size)
{
	void *p = mmap(NULL, n * size, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	return p == MAP_FAILED ? NULL : p;
}

#endif
