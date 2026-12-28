/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Reads the configuration file: see parse.c. What is wrong in it ends the
 * program, with its line.
 */
#ifndef PARSE_H
#define PARSE_H

#include <stdbool.h>
#include "conf.h"

void conf_read(const char *path, struct conf *c);
/* These two come before the rest, and find nothing wrong. */
bool conf_not_ready_reject(const char *path);
int conf_log_level(const char *path);
/* Whether this is one in base64. */
bool conf_good_key(const char *text);
/* What stands in the file of a key, which nobody but root may read. false and what
 * is wrong, never the key. Whoever calls it wipes it.
 */
bool conf_read_key(const char *path, char key[KEY_TEXT + 1], const char **why);

#endif
