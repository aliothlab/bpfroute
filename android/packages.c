// SPDX-License-Identifier: GPL-2.0-or-later
/* bpfroute app packages: apps that are installed for the main user and have
 * network access. packages.list also contains system apps that were uninstalled
 * but remain on the system partition, and apps that are only installed for
 * other users. The app cannot use its own query, because modules that hide apps
 * also filter it. It reads names and icons from the package file, which is
 * readable by all apps.
 */
#define pr_fmt(...) "packages: " __VA_ARGS__
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "app.h"
#include "apps.h"
#include "cmd.h"
#include "lib/log.h"

#define WITHIN 10000 /* ms */

/* android_filesystem_config.h: AID_INET, the group for the permission INTERNET
 */
#define INET 3003

#define PACKAGE "package:"
#define UIDS " uid:"

/* numbers: separated by commas */
static bool has_number(const char *numbers, __u32 number)
{
	char *end;

	for (;; numbers = end + 1) {
		if (strtoul(numbers, &end, 10) == number && end != numbers)
			return true;
		if (*end != ',')
			return false;
	}
}

/* Find the path of a package. A line has the format "package:PATH=NAME
 * uid:UID,UID" with the UIDs of all users that have it installed, see
 * PackageManagerShellCommand.java. The path may contain "=". Returns NULL if
 * there is no entry for this name and UID.
 */
static char *path_of(const char *listed, const char *name, __u32 uid)
{
	const char *line, *end, *at, *uids;
	size_t len = strlen(name);

	for (line = listed; *line; line = *end ? end + 1 : end) {
		end = line + strcspn(line, "\n");
		if (strncmp(line, PACKAGE, strlen(PACKAGE)))
			continue;
		line += strlen(PACKAGE);
		at = memrchr(line, '=', end - line);
		if (!at || strncmp(at + 1, name, len) ||
		    strncmp(at + 1 + len, UIDS, strlen(UIDS)))
			continue;
		uids = at + 1 + len + strlen(UIDS);
		return has_number(uids, uid) ? strndup(line, at - line) : NULL;
	}
	return NULL;
}

struct telling {
	const char *listed; /* NULL if the system did not respond */
	bool more;
};

static void tell(void *ctx, const char *name, __u32 uid, const char *groups)
{
	struct telling *t = ctx;
	char *path;

	if (!has_number(groups, INET))
		return;
	path = t->listed ? path_of(t->listed, name, uid) : NULL;
	if (t->listed && !path)
		return;
	printf("%s{\"app\":\"%s\",\"uid\":%u,\"path\":", t->more ? "," : "",
	       name, uid);
	app_string(path);
	putchar('}');
	t->more = true;
	free(path);
}

void show_packages(void)
{
	const char *const argv[] = { "cmd", "package", "list", "packages",
				     "-f",  "-U",      NULL };
	char *listed = cmd_says(argv, WITHIN);
	struct telling t = {};

	if (listed && strstr(listed, PACKAGE))
		t.listed = listed;
	fputs("{\"t\":\"packages\",\"apps\":[", stdout);
	if (!apps_listed(tell, &t))
		die("packages.list: %s", strerror(errno));
	puts("]}");
	free(listed);
}
