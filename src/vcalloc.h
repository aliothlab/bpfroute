/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef VCALLOC_H
#define VCALLOC_H

#include <stddef.h>
#include <stdlib.h>
#include <sys/mman.h>

/* Allocate a zeroed array that is never freed. Pages that have not been written
 * do not use memory, which calloc() does not guarantee. Returns NULL on
 * failure.
 */
static inline void *vcalloc(size_t n, size_t size)
{
#ifdef __SANITIZE_ADDRESS__
	/* LeakSanitizer does not track pointers stored in mappings */
	return calloc(n, size);
#endif
	void *p = mmap(NULL, n * size, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	return p == MAP_FAILED ? NULL : p;
}

#endif
