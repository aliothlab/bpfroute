/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Validation of a configuration, including the requirements of Android. */
#ifndef CHECK_H
#define CHECK_H

#include <stdbool.h>

struct conf;

/* Exits with an error message if the configuration is invalid. */
void check_read(const char *path, struct conf *c);
/* Same, and prints warnings. */
void check(const char *path);
/* Same as check(), but runs in a child process and returns the result. */
bool check_good(const char *path);

#endif
