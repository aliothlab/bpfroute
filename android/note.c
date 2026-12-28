// SPDX-License-Identifier: GPL-2.0-or-later
/* See note.h. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "conf.h"
#include "note.h"
#include "service.h"

const char *note_when(char when[NOTE_WHEN])
{
	const time_t now = time(NULL);
	struct tm tm;

	localtime_r(&now, &tm);
	strftime(when, NOTE_WHEN, "%m-%d %H:%M:%S", &tm);
	return when;
}

void note(const char *format, ...)
{
	char text[1024], when[NOTE_WHEN];
	va_list args;
	int fd;

	va_start(args, format);
	vsnprintf(text, sizeof(text), format, args);
	va_end(args);
	fd = open(LOG_FILE, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
	if (fd < 0)
		return;
	dprintf(fd, "%s bpfroute: service: %s\n", note_when(when), text);
	close(fd);
}

/* A file of /proc, as text. */
static bool read_proc(pid_t pid, const char *name, char *text, size_t size)
{
	char path[64];
	ssize_t n;
	int fd;

	snprintf(path, sizeof(path), "/proc/%d/%s", pid, name);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	n = fd < 0 ? -1 : read(fd, text, size - 1);
	if (fd >= 0)
		close(fd);
	text[n < 0 ? 0 : n] = '\0';
	return n > 0;
}

/* Its program alone: the rest of a command line may have a key. */
static const char *program(pid_t pid, char *text, size_t size)
{
	char *slash;

	if (!read_proc(pid, "cmdline", text, size))
		return "?";
	text[strcspn(text, " ")] = '\0';
	slash = strrchr(text, '/');
	return slash ? slash + 1 : text;
}

/* false once there is none */
static bool parent_and_user(pid_t pid, pid_t *parent, unsigned int *uid)
{
	char status[1024];
	const char *p, *u;

	if (!read_proc(pid, "status", status, sizeof(status)))
		return false;
	p = strstr(status, "\nPPid:");
	u = strstr(status, "\nUid:");
	return p && u && sscanf(p, "\nPPid: %d", parent) == 1 &&
	       sscanf(u, "\nUid: %u", uid) == 1;
}

void note_command(const char *what)
{
	char by[768] = "", name[256];
	unsigned int uid;
	pid_t pid, parent;
	size_t n = 0;

	/* the first process has started all of them */
	for (pid = getppid();
	     pid > 1 && n < sizeof(by) && parent_and_user(pid, &parent, &uid);
	     pid = parent)
		n += snprintf(by + n, sizeof(by) - n, "%s%s %d (user %u)",
			      n ? ", of " : "",
			      program(pid, name, sizeof(name)), pid, uid);
	note("command %s, process %d of %s", what, getpid(), n ? by : "init");
}
