/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Who has ended a process of this program: see ended_by() in bpf/android.bpf.c. */
#ifndef ENDINGS_H
#define ENDINGS_H

#include <sys/types.h>

/* The programs are loaded: from now on it is noted. Says what was noted before. */
void endings_start(void);
/* The service is this process now, 0 if none is known. Says what became of the one
 * before.
 */
void endings_service(pid_t pid);
/* A process of the daemon's was started, maybe again. */
void endings_say(void);

#endif
