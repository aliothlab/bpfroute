/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CONFINE_H
#define CONFINE_H

#include <stdbool.h>

/* From here on nothing that comes from the network can use a capability, reach
 * a file, or ask the kernel for anything that this program does not need while
 * it runs. A server reads /etc/resolv.conf again when there is another one, and
 * that may lead to somewhere below /run.
 */
void confine(bool server);
/* For the helper: it keeps its capabilities, and has seven system calls. */
void confine_helper(void);

#endif
