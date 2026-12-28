// SPDX-License-Identifier: GPL-2.0-or-later
/* An Android phone: see src/platform.h. */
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

/* What else has rules here is known, so these are not for the user to choose. */
void platform_defaults(struct conf *c)
{
	c->mark_tproxy = MARK;
	c->rule_priority = PRIORITY;
	c->rule_table = TABLE;
}
