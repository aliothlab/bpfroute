/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Interfaces used by outbounds, see exits.c. */
#ifndef EXITS_H
#define EXITS_H

#include <stdbool.h>
#include <linux/netlink.h>
#include "netstate.h"
#include "routing.h"
#include "state.h"

/* Set the outbounds of the current configuration. */
void exits_set(const struct routing *now);

/* Update the state of the interfaces. Those that are gone or have changed are
 * withdrawn from the programs. Returns false if it has to be tried again.
 */
bool exits_update(const struct netstate *now);
/* add the rules and routes of the outbounds */
bool exits_add_policy(struct policy *want, const struct netstate *now);
/* announce the interfaces to the programs, after the policy has been applied */
bool exits_publish(void);
/* whether a notification concerns a route that is copied from the main table */
bool exits_use_route(struct nlmsghdr *h);

bool exits_same(const struct path *a, const struct path *b);
void exits_withdraw(void);

#endif
