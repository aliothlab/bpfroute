/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CONFINE_H
#define CONFINE_H

#include <stdbool.h>

/* Drop all capabilities, and restrict access to files and system calls to what
 * is needed at run time. Servers read /etc/resolv.conf again when it changes;
 * it may be a symbolic link to a file below /run.
 */
void confine(bool server);
/* For the helper process, which keeps its capabilities and may use seven system
 * calls.
 */
void confine_helper(void);

#endif
