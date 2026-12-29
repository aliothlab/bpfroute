/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What Arch has and the NDK does not: of glibc, and of the headers of Linux. */
#ifndef OLDER_LIBC_H
#define OLDER_LIBC_H

/* before the first header, which is one of these */
#define _GNU_SOURCE

/* <signal.h> brings this along, and with it a name that src/ss/history.c has
 * too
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
