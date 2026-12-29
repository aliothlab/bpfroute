/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What this program keeps in the kernel, from start to stop: see load.c. In the
 * order in which the daemon calls them.
 */
#ifndef LOAD_H
#define LOAD_H

#include <stdbool.h>
#include <time.h>
#include "conf.h"

/* Ends the program with a word of what is missing if this kernel cannot run it.
 */
void prog_check_kernel(void);
/* The same, and if it does not take the programs. Nothing of them stays. */
void prog_try(void);
/* whether programs of a run before decide now */
bool prog_attached(void);
/* The same, also of another version of this program. */
bool prog_there(void);
/* The time as the tables have it: seconds since the phone started. */
__u32 since_start(void);
/* When the user has started it, by the clock; 0 if nothing is there. */
time_t prog_since(void);
/* Up to when what was decided is not to be shown, in seconds since the phone
 * started; and that it is so.
 */
__u32 prog_cleared(void);
void prog_clear(__u32 now);
/* Ends the program with the rule that is wrong if one with lan-only is not
 * among the first, which ask only who sends.
 */
void prog_check_rules(const struct conf *c);
/* What went wrong is counted from 0 again: those counts were of another
 * version.
 */
void prog_count_again(void);
/* The prefixes of c are gone afterwards. held: there is no client, so what is
 * for a proxy is refused.
 */
void prog_load(struct conf *c, bool held);
void prog_attach(void (*changed)(void));
/* what a child has of the programs is given back */
void prog_release(void);
/* Everything is as it was before the first start. */
void prog_unload(void);

#endif
