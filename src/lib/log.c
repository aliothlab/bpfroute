// SPDX-License-Identifier: GPL-2.0-or-later
/* How a program writes what it has to say; what that is, the callers know. It
 * goes to the stream that systemd opened, each line with its level,
 * sd-daemon(3), and not by the journal's own protocol: the journal looks up the
 * unit of a sender there by its process, and of one that says why it ends, and
 * ends, the last line may come too late for that.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include "log.h"
#include "lib/compiler.h"

#define LIMIT_SECONDS 30
#define LIMIT_LINES 3
#define TEXT_MAX 1024

const char *const log_levels[] = { "err",  "warning", "notice",
				   "info", "debug",   NULL };

static const char *prefix = "";
static bool journal;
static int most = LOG_WARNING;

/* sd-daemon(3): $JOURNAL_STREAM names the stream that journald reads. */
static bool to_journal(void)
{
	const char *stream = getenv("JOURNAL_STREAM");
	unsigned long dev, ino;
	struct stat st;

	return stream && sscanf(stream, "%lu:%lu", &dev, &ino) == 2 &&
	       !fstat(STDERR_FILENO, &st) && st.st_dev == dev &&
	       st.st_ino == ino;
}

void log_init(const char *name, bool named_by_journal, int level)
{
	journal = to_journal();
	prefix = journal && named_by_journal ? "" : name;
	most = level;
}

void log_set_level(int level)
{
	most = level;
}

/* What comes from outside can neither begin a line nor steer a terminal. */
static void put(int level, char *line, unsigned int missed)
{
	const char *colon = *prefix ? ": " : "";
	char priority[4] = "", more[48] = "";
	char *p;

	for (p = line; *p; p++)
		if ((unsigned char)*p < ' ' || *p == 0x7f)
			*p = '?';
	if (journal)
		snprintf(priority, sizeof(priority), "<%d>", level);
	if (missed)
		snprintf(more, sizeof(more), ", %u similar messages suppressed",
			 missed);
	dprintf(STDERR_FILENO, "%s%s%s%s%s\n", priority, prefix, colon, line,
		more);
}

static __printf(3, 0) void print(int level, unsigned int missed,
				 const char *fmt, va_list ap)
{
	char text[TEXT_MAX];
	int err = errno;

	if (level > most)
		return;
	vsnprintf(text, sizeof(text), fmt, ap);
	put(level, text, missed);
	errno = err;
}

void log_line(int level, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	print(level, 0, fmt, ap);
	va_end(ap);
}

void log_die(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	print(LOG_ERR, 0, fmt, ap);
	va_end(ap);
	exit(EXIT_FAILURE);
}

/* Returns whether to print; missed: how many were left out before this one. */
static bool allowed(struct ratelimit *limit, time_t now, unsigned int *missed)
{
	*missed = 0;
	if (!limit->begin || now - limit->begin >= LIMIT_SECONDS) {
		*missed = limit->missed;
		*limit = (struct ratelimit){ .begin = now };
	}
	if (limit->printed < LIMIT_LINES) {
		limit->printed++;
		return true;
	}
	limit->missed++;
	return false;
}

bool log_ratelimited(struct ratelimit *limit, int level, const char *fmt, ...)
{
	struct timespec now;
	unsigned int missed;
	va_list ap;

	if (level > most)
		return false;
	clock_gettime(CLOCK_BOOTTIME, &now);
	if (!allowed(limit, now.tv_sec, &missed))
		return false;
	va_start(ap, fmt);
	print(level, missed, fmt, ap);
	va_end(ap);
	return true;
}

void log_object(int level, const char *kind, const char *name, const char *fmt,
		...)
{
	char text[TEXT_MAX];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	log_line(level, "%s%s: %s", kind, name, text);
}

bool log_object_ratelimited(struct ratelimit *limit, int level,
			    const char *kind, const char *name, const char *fmt,
			    ...)
{
	char text[TEXT_MAX];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	return log_ratelimited(limit, level, "%s%s: %s", kind, name, text);
}

void log_lines(int level, const char *fmt, va_list ap)
{
	char *text, *line, *save;
	int err = errno;

	if (level > most || vasprintf(&text, fmt, ap) < 0)
		return;
	for (line = strtok_r(text, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save))
		put(level, line, 0);
	free(text);
	errno = err;
}
