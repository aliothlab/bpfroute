// SPDX-License-Identifier: GPL-2.0-or-later
/* What the user has chosen for the app is known to LocaleManagerService alone,
 * which answers cmd (LocaleManagerShellCommand.java). It is not there yet when
 * the phone starts. That of the phone is in a property, which
 * ActivityTaskManagerService writes whenever it is changed; until then it is
 * the one of the maker.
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

/* "Locales for APP for user 0 are [zh-CN]", with nothing in [] if there is no
 * choice.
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

/* zh-CN, zh-Hans-SG, zh; but not zh-TW or zh-Hant-HK. Only the first one
 * counts.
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
