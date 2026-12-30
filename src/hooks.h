/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Check that the hooks of the running kernel match those the programs expect.
 * Exits on a mismatch. See hooks.c.
 */
#ifndef HOOKS_H
#define HOOKS_H

void hooks_check_connect(void);
void hooks_check_cgroup(void);

#endif
