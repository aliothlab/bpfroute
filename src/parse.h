/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Parser of the configuration file, see parse.c. Exits on errors, reporting the
 * line number.
 */
#ifndef PARSE_H
#define PARSE_H

#include <stdbool.h>
#include "conf.h"

void conf_read(const char *path, struct conf *c);
/* These settings are read before the rest and never report errors. */
bool conf_not_ready_reject(const char *path);
int conf_log_level(const char *path);
/* Whether text is a valid key in Base64. */
bool conf_good_key(const char *text);
/* Read a key file, which must only be accessible by root. On failure, returns
 * false and sets why, which never contains the key. The caller must wipe the
 * key.
 */
bool conf_read_key(const char *path, char key[KEY_TEXT + 1], const char **why);

#endif
