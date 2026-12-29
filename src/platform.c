// SPDX-License-Identifier: GPL-2.0-or-later
/* A machine with systemd, which may be the router of others: see platform.h. */
#include "platform.h"

const struct missing missing[] = {
	{ "section global", "uplink" },
	{ "set", "app" },
	{ "condition", "app" },
	{ "condition", "uid" },
	{ "condition", "system" },
	{ "condition", "private-dns" },
	{ "dns", "original" },
	{ "target", "lan-only" },
	{},
};

const struct essential essential[] = { {} };

bool platform_owns_key(__u32 uid)
{
	(void)uid;
	return false;
}

bool platform_key_comes(const char *file)
{
	(void)file;
	return false;
}

const char *platform_resolver(const char *url)
{
	(void)url;
	return NULL;
}

/* The marks, the priority and the table are the user's to choose: what else has
 * rules here is not known.
 */
void platform_defaults(struct conf *c)
{
	(void)c;
}
