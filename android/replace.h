/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Files of CONF_DIR that a command writes anew. Whoever reads one meanwhile, or
 * after the phone has lost its power, has the old one or the new one as a
 * whole.
 */
#ifndef REPLACE_H
#define REPLACE_H

#include <stddef.h>

/* One command after the other, until this one ends. */
void replace_alone(void);
/* What is to stand there, beside the file as it is: in PATH.new, for root
 * alone.
 */
void replace_write(const char *path, const char *text, size_t len);
/* It takes the place of the file. */
void replace_done(const char *path);

#endif
