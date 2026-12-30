// SPDX-License-Identifier: GPL-2.0-or-later
/* Linux with systemd, optionally acting as a router. See platform.h. */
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

/* There are no defaults for marks, priority and table, because other software
 * may use the same values.
 */
void platform_defaults(struct conf *c)
{
	(void)c;
}
