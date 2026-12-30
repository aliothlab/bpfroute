/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Definitions of glibc and the Linux headers that the NDK does not have. */
#ifndef OLDER_LIBC_H
#define OLDER_LIBC_H

/* required before the first header */
#define _GNU_SOURCE

/* <signal.h> includes <sys/user.h>, which defines a name that is also used in
 * src/ss/history.c
 */
#ifdef __x86_64__
#define user libc_user
#include <sys/user.h>
#undef user
#endif

#include <linux/inet_diag.h>
#include <malloc.h>
#include <signal.h>
#include <string.h>

static inline const char *sigabbrev_np(int sig)
{
	return sig > 0 && sig < NSIG ? sys_signame[sig] : NULL;
}

static inline int strverscmp(const char *a, const char *b)
{
	return strcmp(a, b);
}

static inline void explicit_bzero(void *p, size_t n)
{
	memset_explicit(p, 0, n);
}

static inline int malloc_trim(size_t pad)
{
	(void)pad;
	return mallopt(M_PURGE, 0);
}

#define IDIAG_TIMER_TIMEWAIT 3

#endif
