// SPDX-License-Identifier: GPL-2.0-only
/* What this program says of itself goes to stderr, one line for each thing. In
 * the journal a line begins with its level, sd-daemon(3). It is the stream that
 * systemd opened and not the journal's own protocol, because the journal looks
 * up the unit of a sender by its process: of one that says why it ends, and
 * ends, the last words may come too late for that.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include "log.h"

#define LIMIT_SECONDS 30
#define LIMIT_LINES 3

static bool journal;
static int most = LOG_WARNING;

/* A command says what went wrong, the service also what it does. */
void log_init(bool service)
{
	const char *stream = getenv("JOURNAL_STREAM");
	unsigned long dev, ino;
	struct stat st;

	journal = stream && sscanf(stream, "%lu:%lu", &dev, &ino) == 2 &&
		  !fstat(STDERR_FILENO, &st) && st.st_dev == dev &&
		  st.st_ino == ino;
	if (service)
		most = journal ? LOG_DEBUG : LOG_INFO;
}

void log_text(int level, const char *fmt, va_list ap)
{
	char *text, *line, *save;
	int err = errno;

	if (level > most || vasprintf(&text, fmt, ap) < 0)
		return;
	for (line = strtok_r(text, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		if (journal)
			dprintf(STDERR_FILENO, "<%d>%s\n", level, line);
		else
			dprintf(STDERR_FILENO, "bpfroute: %s\n", line);
	}
	free(text);
	errno = err;
}

void log_line(int level, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	log_text(level, fmt, ap);
	va_end(ap);
}

void log_die(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	log_text(LOG_ERR, fmt, ap);
	va_end(ap);
	exit(1);
}

/* For what can happen again and again: a few lines, then silence for a while,
 * then how much was left out.
 */
bool log_allowed(struct ratelimit *limit)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	if (!limit->since || ts.tv_sec - limit->since >= LIMIT_SECONDS) {
		if (limit->left_out)
			log_line(LOG_NOTICE, "%u lines like the next left out",
				 limit->left_out);
		*limit = (struct ratelimit){ .since = ts.tv_sec };
	}
	if (limit->said < LIMIT_LINES) {
		limit->said++;
		return true;
	}
	limit->left_out++;
	return false;
}
