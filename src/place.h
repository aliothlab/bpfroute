/* SPDX-License-Identifier: GPL-2.0-or-later */
/* An outbound keeps its place in the list for as long as it has the same name,
 * port, owner and interface, wherever the configuration has it: what the kernel
 * knows of the flows names outbounds by their place. A place that goes to
 * another outbound gets another gen, and what was noted with the one before
 * means nothing from then on, whichever program wrote it.
 */
#ifndef PLACE_H
#define PLACE_H

#include "conf.h"
#include "state.h"

/* Puts the outbounds of c in their places, and what refers to
 * them; outs is what the programs are to know. were: the interfaces that the
 * ones before have for themselves.
 */
void place_outbounds(struct conf *c, const struct exit_routing *were,
		     struct outbound *outs);

/* what the outbound needs to have an interface for itself, zeros if nothing */
struct exit_routing exit_routing(const struct conf_out *o);

#endif
