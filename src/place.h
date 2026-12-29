/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Flows in the kernel refer to outbounds by index. An outbound therefore keeps
 * its slot while its name, port, owner and interface are unchanged, regardless
 * of its position in the configuration. When a slot is reused, its gen changes,
 * which invalidates all entries of the previous outbound.
 */
#ifndef PLACE_H
#define PLACE_H

#include "conf.h"
#include "state.h"

/* Reorder the outbounds of c by slot and update all references to them. outs is
 * filled for the programs. were are the interfaces of the previous
 * configuration.
 */
void place_outbounds(struct conf *c, const struct exit_routing *were,
		     struct outbound *outs);

/* routing of an outbound with an interface, all zeros for others */
struct exit_routing exit_routing(const struct conf_out *o);

#endif
