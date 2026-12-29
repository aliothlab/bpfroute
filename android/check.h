/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Whether a configuration can be used, by the parser and by what is so of this
 * system alone.
 */
#ifndef CHECK_H
#define CHECK_H

#include <stdbool.h>

struct conf;

/* Ends the program with what is wrong. */
void check_read(const char *path, struct conf *c);
/* The same, and what is worth a word is said. */
void check(const char *path);
/* As check(), but whatever it says this process goes on. */
bool check_good(const char *path);

#endif
