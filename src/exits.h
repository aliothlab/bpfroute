/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Interfaces used by outbounds, see exits.c. */
#ifndef EXITS_H
#define EXITS_H

#include <linux/netlink.h>
#include "state.h"

/* Set the interfaces of the current configuration, indexed by outbound, and
 * those of the previous one, whose programs are still attached.
 */
void exits_set(const struct exit_routing *now, const struct exit_routing *was);
/* The previous programs are detached. Removes their interfaces and closes the
 * sockets using their marks.
 */
void exits_replaced(void);
/* remove everything */
void exits_remove(void);
/* remove the remains of a start that failed before attaching the programs */
void exits_forget(const struct exit_routing *was);

bool exits_any(void);
bool exits_same(const struct exit_routing *a, const struct exit_routing *b);
/* Apply the current state and keep it up to date. */
void exits_start(void);
/* handle an rtnetlink notification */
void exits_noted(struct nlmsghdr *h);
/* resynchronise after lost rtnetlink notifications */
void exits_lost(void);

#endif
