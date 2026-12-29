// SPDX-License-Identifier: GPL-2.0-or-later
#include <stdio.h>
#include <syslog.h>
#include "refusal.h"

static const struct {
	int level;
	const char *text;
} refusals[REFUSAL_MAX] = {
#define REFUSAL(name, severity, words) \
	[REFUSAL_##name] = { .level = severity, .text = words },
#include "refusal_list.h"
};

int refusal_level(struct refusal why)
{
	return refusals[why.reason].level;
}

const char *refusal_str(struct refusal why, char text[REFUSAL_TEXT])
{
	if (!why.by)
		return refusals[why.reason].text;
	snprintf(text, REFUSAL_TEXT, "%s by %llu s", refusals[why.reason].text,
		 (unsigned long long)why.by);
	return text;
}
