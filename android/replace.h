/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Atomic replacement of files in CONF_DIR. Readers see either the old or the
 * new content, also after a power failure.
 */
#ifndef REPLACE_H
#define REPLACE_H

#include <stddef.h>

/* Serialize commands that modify files. The lock is held until the process
 * exits.
 */
void replace_alone(void);
/* Write the new content to PATH.new, readable only by root. */
void replace_write(const char *path, const char *text, size_t len);
/* Replace the file with PATH.new. */
void replace_done(const char *path);

#endif
