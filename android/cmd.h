/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What a service of the system answers: see cmd.c. */
#ifndef CMD_H
#define CMD_H

/* argv: "cmd", the service and what it is asked. What it has said until it was
 * done, or within so many milliseconds; NULL if there is none. The caller frees
 * it.
 */
char *cmd_says(const char *const argv[], int within);

#endif
