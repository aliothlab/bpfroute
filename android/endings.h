/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Who has ended a process of this program: see ended_by() in bpf/android.bpf.c.
 */
#ifndef ENDINGS_H
#define ENDINGS_H

/* In the daemon, with the programs loaded: from now on it is noted. */
void endings_start(void);
/* It is noted of this process from now on, which is that one: ENDING_*. Says
 * what was noted before.
 */
void endings_note(int of);
/* Says what was noted since the last time. */
void endings_say(void);

#endif
