/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the kernel has in compiler_attributes.h and array_size.h, by the same
 * names.
 */
#ifndef COMPILER_H
#define COMPILER_H

#define __printf(a, b) __attribute__((__format__(printf, a, b)))
#define __noreturn __attribute__((__noreturn__))
#define __aligned(x) __attribute__((__aligned__(x)))
#define __used __attribute__((__used__))

/* for sparse, which tells __be32 from __u32: this change of type is meant */
#ifdef __CHECKER__
#define __force __attribute__((__force__))
#else
#define __force
#endif

#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))

#endif
