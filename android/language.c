// SPDX-License-Identifier: GPL-2.0-or-later
/* The language selected for the app is managed by LocaleManagerService and read
 * with cmd (LocaleManagerShellCommand.java). The service is not available early
 * during boot. The system language is in a property that
 * ActivityTaskManagerService updates when it is changed. Until then, the
 * default of the vendor applies.
 */
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/system_properties.h>
#include "cmd.h"
#include "language.h"
#include "paths.h"
#include "lib/compiler.h"
#include "lib/strscpy.h"

#define WITHIN 2000 /* ms */

/* Parse "Locales for APP for user 0 are [zh-CN]". The brackets are empty if no
 * language was selected.
 */
static void of_app(char *tags, size_t size)
{
	const char *const argv[] = { "cmd",    "locale", "get-app-locales",
				     APP_NAME, "--user", "0",
				     NULL };
	char *text = cmd_says(argv, WITHIN), *from, *to;

	*tags = '\0';
	from = text ? strchr(text, '[') : NULL;
	to = from ? strchr(from, ']') : NULL;
	if (to && (size_t)(to - from) <= size) {
		*to = '\0';
		strscpy(tags, from + 1, size);
	}
	free(text);
}

/* Matches zh-CN, zh-Hans-SG and zh, but not zh-TW or zh-Hant-HK. Only the first
 * language is considered.
 */
static bool chinese(char *tags)
{
	static const char *const others[] = { "-Hant", "-TW", "-HK", "-MO" };
	size_t i;

	tags[strcspn(tags, ",")] = '\0';
	if (strncmp(tags, "zh", 2) || (tags[2] && tags[2] != '-'))
		return false;
	if (strstr(tags, "-Hans"))
		return true;
	for (i = 0; i < ARRAY_SIZE(others); i++)
		if (strstr(tags, others[i]))
			return false;
	return true;
}

enum language language_now(void)
{
	char tags[PROP_VALUE_MAX];

	of_app(tags, sizeof(tags));
	if (!*tags)
		__system_property_get("persist.sys.locale", tags);
	if (!*tags)
		__system_property_get("ro.product.locale", tags);
	return chinese(tags) ? CHINESE : ENGLISH;
}

const char *language_tag(enum language language)
{
	return language == CHINESE ? "zh-CN" : "en";
}
