// SPDX-License-Identifier: GPL-2.0-or-later
/* bpfroute app packages: the apps that the main user has installed and that may
 * use the network. packages.list has more than those: an app of the system that
 * was uninstalled, as its file stays, and one that only another user has. A
 * module can hide some from the app, which has its own question to the system
 * answered with less then. The name and the icon it reads from the file of the
 * package, as anybody can.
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

/* android_filesystem_config.h: AID_INET, which goes with the permission
 * INTERNET
 */
#define INET 3003

#define PACKAGE "package:"
#define UIDS " uid:"

/* numbers: with a comma between them */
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

/* A line is "package:PATH=NAME uid:NUMBER,NUMBER", with the number that it has
 * for each user who has it installed: PackageManagerShellCommand.java. A path
 * may have a = as well. NULL if there is none for this name and number.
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
	const char *listed; /* NULL: the system does not say */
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
