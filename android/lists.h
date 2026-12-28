/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The commands for the lists of apps, which are for programs: see lists.c. */
#ifndef LISTS_H
#define LISTS_H

struct conf;

/* The sets of apps, the rules that have them, and what is in them. */
void lists_show(const struct conf *c);
/* All of them anew, from the standard input. */
void lists_set(const struct conf *c);

#endif
