// SPDX-License-Identifier: GPL-2.0-or-later
/* One line on stderr for each thing. In the journal a line begins with its
 * level, sd-daemon(3). It stands among those of the program that started this
 * one, so it says from whom it is.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include "log.h"

#define LIMIT_SECONDS 30
#define LIMIT_LINES 3

/* from LOG_ERR on, as systemd names them */
const char *const log_levels[] = { "err",  "warning", "notice",
				   "info", "debug",   NULL };

static bool journal;
static int most = LOG_INFO;

void log_init(void)
{
	const char *stream = getenv("JOURNAL_STREAM");
	unsigned long dev, ino;
	struct stat st;

	journal = stream && sscanf(stream, "%lu:%lu", &dev, &ino) == 2 &&
		  !fstat(STDERR_FILENO, &st) && st.st_dev == dev &&
		  st.st_ino == ino;
}

void log_set_level(int level)
{
	most = level;
}

static void __attribute__((format(printf, 2, 0)))
text(int level, const char *fmt, va_list ap)
{
	char line[1024];
	int err = errno;

	if (level > most)
		return;
	vsnprintf(line, sizeof(line), fmt, ap);
	if (journal)
		dprintf(STDERR_FILENO, "<%d>shadowsocks: %s\n", level, line);
	else
		dprintf(STDERR_FILENO, "shadowsocks: %s\n", line);
	errno = err;
}

void log_line(int level, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	text(level, fmt, ap);
	va_end(ap);
}

void log_die(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	text(LOG_ERR, fmt, ap);
	va_end(ap);
	exit(1);
}

/* For what can happen again and again: a few lines, then silence for a while,
 * then how much was left out, at the level of what was.
 */
bool log_allowed(struct ratelimit *limit, int level)
{
	struct timespec ts;

	if (level > most)
		return false;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	if (!limit->since || ts.tv_sec - limit->since >= LIMIT_SECONDS) {
		if (limit->missed)
			log_line(level, "%u messages suppressed",
				 limit->missed);
		*limit = (struct ratelimit){ .since = ts.tv_sec };
	}
	if (limit->printed < LIMIT_LINES) {
		limit->printed++;
		return true;
	}
	limit->missed++;
	return false;
}
