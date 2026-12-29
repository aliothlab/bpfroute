/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What a command says in the log itself. The service may be gone before it
 * reads a line, as with the one that ends it.
 */
#ifndef NOTE_H
#define NOTE_H

#include <stddef.h>
#include "lib/compiler.h"

#define NOTE_WHEN 32
/* The time as the lines of the log have it. */
const char *note_when(char when[NOTE_WHEN]);
void __printf(1, 2) note(const char *format, ...);
/* That this process is to do this, and who has started it: each process up to
 * the first, by the name of its program or, if it is an app, of its package.
 */
void note_command(const char *what);

#endif
