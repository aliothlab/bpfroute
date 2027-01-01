/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Programs attached to the interfaces, see ifaces.c. */
#ifndef IFACES_H
#define IFACES_H

#include <stdbool.h>
#include "netstate.h"

/* Attach the programs to new interfaces, and remove the entries of those that
 * are gone. Returns false if an interface failed and has to be tried again.
 */
bool ifaces_attach(const struct netstate *now);
/* An interface was removed. Another one may already have the same index. */
void ifaces_forget(__u32 index);
/* log the configured interfaces that do not exist yet */
void ifaces_await(const struct netstate *now);

#endif
