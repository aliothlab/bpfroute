/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Whether the hooks of the running kernel are those that the programs know: ends
 * the program if not. See hooks.c.
 */
#ifndef HOOKS_H
#define HOOKS_H

void hooks_check_connect(void);
void hooks_check_cgroup(void);

#endif
