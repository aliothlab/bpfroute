// SPDX-License-Identifier: GPL-2.0-or-later
/* What the user has chosen for the app is known to LocaleManagerService alone, which
 * answers cmd (LocaleManagerShellCommand.java). It is not there yet when the phone
 * starts. That of the phone is in a property, which ActivityTaskManagerService writes
 * whenever it is changed; until then it is the one of the maker.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "language: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <sys/system_properties.h>
#include <sys/wait.h>
#include "language.h"
#include "paths.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/strscpy.h"

#define WITHIN 2000 /* ms */

/* "Locales for APP for user 0 are [zh-CN]", with nothing in [] if there is no choice.
 * What it writes to is a pipe for the reason in settings.c. Whoever has the other end
 * then may never close it, so its end is not waited for.
 */
static void of_app(char *tags, size_t size)
{
	char *argv[] = { "cmd", "locale", "get-app-locales", APP_NAME, "--user",
			 "0",	NULL };
	char line[256] = "", *from, *to;
	int fds[2], none;
	pid_t pid;

	*tags = '\0';
	if (access(CMD, X_OK) || pipe2(fds, O_CLOEXEC))
		return;
	pid = fork();
	if (!pid) {
		none = open("/dev/null", O_RDWR | O_CLOEXEC);
		if (none < 0 || dup2(none, STDIN_FILENO) < 0 ||
		    dup2(fds[1], STDOUT_FILENO) < 0 ||
		    dup2(none, STDERR_FILENO) < 0)
			_exit(1);
		execv(CMD, argv);
		_exit(1);
	}
	close(fds[1]);
	if (pid > 0 &&
	    poll(&(struct pollfd){ fds[0], POLLIN, 0 }, 1, WITHIN) == 1 &&
	    read(fds[0], line, sizeof(line) - 1) < 0)
		line[0] = '\0';
	close(fds[0]);
	if (pid > 0) {
		kill(pid, SIGKILL);
		while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
			;
	}
	from = strchr(line, '[');
	to = from ? strchr(from, ']') : NULL;
	if (!to || (size_t)(to - from) > size)
		return;
	*to = '\0';
	strscpy(tags, from + 1, size);
}

/* zh-CN, zh-Hans-SG, zh; but not zh-TW or zh-Hant-HK. Only the first one counts. */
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
