/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef STRSCPY_H
#define STRSCPY_H

#include <string.h>
#include <linux/errno.h>
#include <sys/types.h>

/* Copies a string like strscpy() in the kernel: what does not fit is cut, and
 * to ends with a zero in any case. Returns how long the copy is, or -E2BIG if
 * it was cut.
 */
static inline ssize_t strscpy(char *to, const char *from, size_t size)
{
	size_t n = strnlen(from, size);

	if (!size)
		return -E2BIG;
	if (n == size) {
		memcpy(to, from, size - 1);
		to[size - 1] = '\0';
		return -E2BIG;
	}
	memcpy(to, from, n + 1);
	return n;
}

#endif
