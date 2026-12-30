/* SPDX-License-Identifier: GPL-2.0-or-later */
/* bpfroute apps, see lists.c. */
#ifndef LISTS_H
#define LISTS_H

struct conf;

/* Print the app sets, the rules that use them and their apps. */
void lists_show(const struct conf *c);
/* Replace all lists with those read from stdin. */
void lists_set(const struct conf *c);

#endif
