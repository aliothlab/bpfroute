/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Log messages of commands. They are written directly to the log file, because
 * the service may have stopped, for example by this command.
 */
#ifndef NOTE_H
#define NOTE_H

#include <stddef.h>
#include "lib/compiler.h"

#define NOTE_WHEN 32
/* Current time in the format of the log. */
const char *note_when(char when[NOTE_WHEN]);
void __printf(1, 2) note(const char *format, ...);
/* Log the command and all its parent processes, by program name or, for apps,
 * package name.
 */
void note_command(const char *what);

#endif
