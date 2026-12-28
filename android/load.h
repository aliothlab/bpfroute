/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What this program keeps in the kernel, from start to stop: see load.c. In the
 * order in which the daemon calls them.
 */
#ifndef LOAD_H
#define LOAD_H

#include <stdbool.h>
#include "conf.h"

/* Ends the program with a word of what is missing if this kernel cannot run it. */
void prog_check_kernel(void);
/* whether programs of a run before decide now */
bool prog_attached(void);
/* Ends the program with the rule that is wrong if one with lan-only is not among the
 * first, which ask only who sends.
 */
void prog_check_rules(const struct conf *c);
/* The prefixes of c are gone afterwards. */
void prog_load(struct conf *c);
void prog_attach(void (*changed)(void));
/* what a child has of the programs is given back */
void prog_release(void);
/* Everything is as it was before the first start. */
void prog_unload(void);

#endif
