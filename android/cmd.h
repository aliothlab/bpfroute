/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Queries to system services through cmd, see cmd.c. */
#ifndef CMD_H
#define CMD_H

/* argv: "cmd", the service and its arguments. Returns the output, which the
 * caller must free, or NULL if it did not finish within the given number of
 * milliseconds.
 */
char *cmd_says(const char *const argv[], int within);

#endif
