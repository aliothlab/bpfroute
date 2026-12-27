// SPDX-License-Identifier: GPL-2.0-or-later
#include <inttypes.h>
#include <stdio.h>
#include "refusal.h"

static const struct {
	int level;
	const char *text;
} refusals[REFUSAL_MAX] = {
#define X(name, level, text) [REFUSAL_##name] = { level, text },
	REFUSALS(X)
#undef X
};

int refusal_level(struct refusal why)
{
	return refusals[why.reason].level;
}

const char *refusal_str(struct refusal why, char text[REFUSAL_TEXT])
{
	if (!why.by)
		return refusals[why.reason].text;
	snprintf(text, REFUSAL_TEXT, "%s by %" PRIu64 " s",
		 refusals[why.reason].text, why.by);
	return text;
}
