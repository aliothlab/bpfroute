/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Logging to stderr, one line per event. */
#ifndef LOG_H
#define LOG_H

#include <stdarg.h>
#include <stdbool.h>
#include <syslog.h>
#include <time.h>
#include "compiler.h"

/* As in the kernel's printk.h, a file defines pr_fmt() before its includes to
 * add a prefix. The format string is part of the variadic arguments, which
 * avoids the need for ", ##__VA_ARGS__".
 */
#ifndef pr_fmt
#define pr_fmt(...) __VA_ARGS__
#endif

#define die(...) log_die(pr_fmt(__VA_ARGS__))
#define pr_err(...) log_line(LOG_ERR, pr_fmt(__VA_ARGS__))
#define pr_warn(...) log_line(LOG_WARNING, pr_fmt(__VA_ARGS__))
#define pr_notice(...) log_line(LOG_NOTICE, pr_fmt(__VA_ARGS__))
#define pr_info(...) log_line(LOG_INFO, pr_fmt(__VA_ARGS__))
#define pr_debug(...) log_line(LOG_DEBUG, pr_fmt(__VA_ARGS__))

/* Use one limit for each object and reason, so that unrelated messages do not
 * suppress each other. Initialised with zeros.
 */
struct ratelimit {
	time_t begin;
	unsigned int printed;
	unsigned int missed;
};

/* For messages with a single object and reason. */
#define pr_ratelimited(level, ...)                                   \
	do {                                                         \
		static struct ratelimit limit;                       \
		log_ratelimited(&limit, level, pr_fmt(__VA_ARGS__)); \
	} while (0)

extern const char *const log_levels[];

/* name is printed before each line, unless the journal already adds it. */
void log_init(const char *name, bool named_by_journal, int level);
void log_set_level(int level);

void __printf(2, 3) log_line(int level, const char *fmt, ...);
/* Returns whether the line was printed. */
bool __printf(3, 4) log_ratelimited(struct ratelimit *limit, int level,
				    const char *fmt, ...);
void __noreturn __printf(1, 2) log_die(const char *fmt, ...);
/* Log a message about an object, like netdev_printk() in the kernel. The line
 * starts with kind, which is empty or ends with a space, followed by the name.
 */
void __printf(4, 5) log_object(int level, const char *kind, const char *name,
			       const char *fmt, ...);
bool __printf(5, 6) log_object_ratelimited(struct ratelimit *limit, int level,
					   const char *kind, const char *name,
					   const char *fmt, ...);

/* Log multi-line output of a library. */
void __printf(2, 0) log_lines(int level, const char *fmt, va_list ap);

#endif
