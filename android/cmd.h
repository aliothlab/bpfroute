/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What a service of the system answers: see cmd.c. */
#ifndef CMD_H
#define CMD_H

/* argv: "cmd", the service and what it is asked. All that it said; NULL if it
 * was not done within so many milliseconds. The caller frees it.
 */
char *cmd_says(const char *const argv[], int within);

#endif
