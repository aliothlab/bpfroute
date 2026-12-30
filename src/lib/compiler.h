/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Subset of the kernel's compiler_attributes.h and array_size.h, using the same
 * names.
 */
#ifndef COMPILER_H
#define COMPILER_H

#define __printf(a, b) __attribute__((__format__(printf, a, b)))
#define __noreturn __attribute__((__noreturn__))
#define __aligned(x) __attribute__((__aligned__(x)))
#define __used __attribute__((__used__))
#define noinline __attribute__((__noinline__))

/* Tells sparse that a cast between __be32 and __u32 is intended. */
#ifdef __CHECKER__
#define __force __attribute__((__force__))
#else
#define __force
#endif

#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))

#endif
