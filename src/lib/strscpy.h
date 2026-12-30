/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef STRSCPY_H
#define STRSCPY_H

#include <string.h>
#include <linux/errno.h>
#include <sys/types.h>

/* Same as strscpy() in the kernel: the result is always terminated. Returns its
 * length, or -E2BIG if it was truncated.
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
