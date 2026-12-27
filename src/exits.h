/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The interfaces that outbounds have for themselves: see exits.c. */
#ifndef EXITS_H
#define EXITS_H

#include <linux/netlink.h>
#include "state.h"

/* Those of this configuration, by the places of their outbounds, and those that
 * the programs before it still go by.
 */
void exits_set(const struct exit_routing *now, const struct exit_routing *was);
/* The programs before are gone: what was theirs alone goes as well, with the
 * sockets that they gave a mark.
 */
void exits_replaced(void);
/* all of it */
void exits_remove(void);
/* what a run that never got its programs attached has left */
void exits_forget(const struct exit_routing *was);

bool exits_any(void);
bool exits_same(const struct exit_routing *a, const struct exit_routing *b);
/* a change that rtnetlink tells of */
void exits_noted(struct nlmsghdr *h);
/* What is there now, and everything as it has to be for that; false if some of
 * it is to be tried again.
 */
bool exits_update(void);
bool exits_changed(void);
/* some of what rtnetlink told is lost */
void exits_lost(void);

#endif
