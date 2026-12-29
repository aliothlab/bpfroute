/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What a program says of itself: one line on stderr for each event. */
#ifndef LOG_H
#define LOG_H

#include <stdarg.h>
#include <stdbool.h>
#include <syslog.h>
#include <time.h>
#include "compiler.h"

/* As in the kernel's printk.h, a file defines pr_fmt() before its includes to
 * name its subsystem. The format is the first of its arguments and not the only
 * one: so nothing has to be done about the comma where no other follows, for
 * which the kernel writes ", ##__VA_ARGS__".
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

/* A limit belongs to whatever repeats: an object and a reason. Two events that
 * must not silence each other have two limits. All zeros is a new one.
 */
struct ratelimit {
	time_t begin;
	unsigned int printed;
	unsigned int missed;
};

/* For a place that has only one object and one reason. */
#define pr_ratelimited(level, ...)                                   \
	do {                                                         \
		static struct ratelimit limit;                       \
		log_ratelimited(&limit, level, pr_fmt(__VA_ARGS__)); \
	} while (0)

extern const char *const log_levels[];

/* name: stands before each line, unless the journal has it already. */
void log_init(const char *name, bool named_by_journal, int level);
void log_set_level(int level);

void __printf(2, 3) log_line(int level, const char *fmt, ...);
/* Whether it was written. */
bool __printf(3, 4) log_ratelimited(struct ratelimit *limit, int level,
				    const char *fmt, ...);
void __noreturn __printf(1, 2) log_die(const char *fmt, ...);
/* The same about one of several objects, like netdev_printk() in the kernel: the
 * line begins with kind, which ends in a space or is empty, and its name.
 */
void __printf(4, 5) log_object(int level, const char *kind, const char *name,
			       const char *fmt, ...);
bool __printf(5, 6) log_object_ratelimited(struct ratelimit *limit, int level,
					   const char *kind, const char *name,
					   const char *fmt, ...);

/* Text of a library, of several lines. */
void __printf(2, 0) log_lines(int level, const char *fmt, va_list ap);

#endif
