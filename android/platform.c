// SPDX-License-Identifier: GPL-2.0-or-later
/* An Android phone: see src/platform.h. */
#include <string.h>
#include <unistd.h>
#include "platform.h"
#include "bpf/android.h"

const struct missing missing[] = {
	{ "section", "inbound" },	 { "section global", "lan" },
	{ "section global", "mark" },	 { "section global", "rule" },
	{ "section global", "monitor" }, { "outbound", "owner" },
	{ "outbound", "oifname" },	 { "outbound", "mark" },
	{ "outbound", "table" },	 { "type", "tproxy" },
	{ "condition", "skuid" },	 { "condition", "skgid" },
	{ "condition", "proc" },	 { "condition", "unit" },
	{ "condition", "unix" },	 { "condition", "iifname" },
	{ "condition", "inbound" },	 { "condition", "smac" },
	{ "condition", "saddr" },	 {},
};

/* The app of APP_KEY, which has its own user. */
bool platform_owns_key(__u32 uid)
{
	return uid >= FIRST_APP;
}

/* Not before the phone was unlocked, or not until the app has it again. */
bool platform_key_comes(const char *file)
{
	return !strcmp(file, APP_KEY) && access(file, F_OK);
}

/* What else has rules here is known, so these are not for the user to choose. */
void platform_defaults(struct conf *c)
{
	c->mark_tproxy = MARK;
	c->rule_priority = PRIORITY;
	c->rule_table = TABLE;
}
