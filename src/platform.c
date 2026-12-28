// SPDX-License-Identifier: GPL-2.0-or-later
/* A machine with systemd, which may be the router of others: see platform.h. */
#include "platform.h"

const struct missing missing[] = {
	{ "section global", "uplink" },
	{ "set", "app" },
	{ "condition", "app" },
	{ "condition", "uid" },
	{ "dns", "original" },
	{ "target", "lan-only" },
	{},
};

/* The marks, the priority and the table are the user's to choose: what else has
 * rules here is not known.
 */
void platform_defaults(struct conf *c)
{
	(void)c;
}
