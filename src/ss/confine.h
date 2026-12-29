/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CONFINE_H
#define CONFINE_H

#include <stdbool.h>
#include <linux/errno.h>

/* A system call that is not on the list fails as in a kernel that does not have
 * it: libraries are prepared for that.
 */
#define NOT_ON_LIST ENOSYS

/* From here on nothing that comes from the network can use a capability, reach
 * a file, or ask the kernel for anything that this program does not need while
 * it runs. A server reads /etc/resolv.conf again when there is another one, and
 * that may lead to somewhere below /run.
 */
void confine(bool server);
/* For the helper: it keeps its capabilities, and has seven system calls. */
void confine_helper(void);

#endif
