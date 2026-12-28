// SPDX-License-Identifier: GPL-2.0-or-later
/* See replace.h. */
#define _GNU_SOURCE
#define pr_fmt(...) "config: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/file.h>
#include "conf.h"
#include "replace.h"
#include "lib/log.h"

static const char *beside(const char *path)
{
	static char name[PATH_MAX];

	if (snprintf(name, sizeof(name), "%s.new", path) >= (int)sizeof(name))
		die("%s: too long", path);
	return name;
}

void replace_alone(void)
{
	int dir = open(CONF_DIR, O_RDONLY | O_DIRECTORY | O_CLOEXEC);

	if (dir < 0 || flock(dir, LOCK_EX))
		die(CONF_DIR ": %s", strerror(errno));
}

void replace_write(const char *path, const char *text, size_t len)
{
	const char *name = beside(path);
	int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);

	if (fd < 0 || (len && write(fd, text, len) != (ssize_t)len) ||
	    fsync(fd))
		die("%s: %s", name, strerror(errno));
	close(fd);
}

void replace_done(const char *path)
{
	if (rename(beside(path), path))
		die("%s: %s", path, strerror(errno));
}
