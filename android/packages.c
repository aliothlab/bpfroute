// SPDX-License-Identifier: GPL-2.0-or-later
/* bpfroute app packages: the apps that may use the network. A module can hide some of
 * them from the app, which has its own question to the system answered with less then.
 * The name and the icon it reads from the file of the package, as anybody can.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "packages: " __VA_ARGS__
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "app.h"
#include "apps.h"
#include "cmd.h"
#include "bpf/android.h"
#include "lib/log.h"

#define WITHIN 10000 /* ms */

/* android_filesystem_config.h: AID_INET, which goes with the permission INTERNET */
#define INET 3003

/* A line is "package:PATH=NAME uid:NUMBER": PackageManagerShellCommand.java. A path may
 * have a = as well. NULL if there is none for this name.
 */
static char *path_of(const char *listed, const char *name)
{
	const char *line, *end, *at;
	size_t len = strlen(name);

	for (line = listed; line && *line; line = *end ? end + 1 : end) {
		end = line + strcspn(line, "\n");
		if (strncmp(line, "package:", 8))
			continue;
		line += 8;
		at = memrchr(line, '=', end - line);
		if (at && !strncmp(at + 1, name, len) &&
		    strchr(" \r\n", at[1 + len]))
			return strndup(line, at - line);
	}
	return NULL;
}

struct telling {
	const char *listed;
	bool more;
};

static void tell(void *ctx, const char *name, __u32 uid, const char *groups)
{
	struct telling *t = ctx;
	char *path;

	for (; groups; groups = strchr(groups, ',')) {
		groups += *groups == ',';
		if (strtoul(groups, NULL, 10) == INET)
			break;
	}
	if (!groups)
		return;
	path = path_of(t->listed, name);
	printf("%s{\"app\":\"%s\",\"uid\":%u,\"path\":", t->more ? "," : "",
	       name, uid);
	app_string(path);
	putchar('}');
	t->more = true;
	free(path);
}

void show_packages(void)
{
	char *const argv[] = { "cmd", "package", "list", "packages",
			       "-f",  "-U",	 NULL };
	char *listed = cmd_says(argv, WITHIN);
	struct telling t = { .listed = listed };

	fputs("{\"t\":\"packages\",\"apps\":[", stdout);
	if (!apps_listed(tell, &t))
		die("packages.list: %s", strerror(errno));
	puts("]}");
	free(listed);
}
