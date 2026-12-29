/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What a program says of itself: one line on stderr for each event. */
#ifndef LOG_H
#define LOG_H

#include <stdarg.h>
#include <stdbool.h>
#include <syslog.h>
#include <time.h>

/* As in the kernel's printk.h, a file defines pr_fmt() before its includes to
 * name its subsystem.
 */
#ifndef pr_fmt
#define pr_fmt(fmt) fmt
#endif

#define die(fmt, ...) log_die(pr_fmt(fmt) __VA_OPT__(,) __VA_ARGS__)
#define pr_err(fmt, ...) \
	log_line(LOG_ERR, pr_fmt(fmt) __VA_OPT__(,) __VA_ARGS__)
#define pr_warn(fmt, ...) \
	log_line(LOG_WARNING, pr_fmt(fmt) __VA_OPT__(,) __VA_ARGS__)
#define pr_notice(fmt, ...) \
	log_line(LOG_NOTICE, pr_fmt(fmt) __VA_OPT__(,) __VA_ARGS__)
#define pr_info(fmt, ...) \
	log_line(LOG_INFO, pr_fmt(fmt) __VA_OPT__(,) __VA_ARGS__)
#define pr_debug(fmt, ...) \
	log_line(LOG_DEBUG, pr_fmt(fmt) __VA_OPT__(,) __VA_ARGS__)

/* A limit belongs to whatever repeats: an object and a reason. Two events that
 * must not silence each other have two limits. All zeros is a new one.
 */
struct ratelimit {
	time_t begin;
	unsigned int printed;
	unsigned int missed;
};

/* For a place that has only one object and one reason. */
#define pr_ratelimited(level, fmt, ...)                                 \
	do {                                                            \
		static struct ratelimit limit;                          \
                                                                        \
		log_ratelimited(&limit, level,                          \
				pr_fmt(fmt) __VA_OPT__(,) __VA_ARGS__); \
	} while (0)

extern const char *const log_levels[];

/* name: stands before each line, unless the journal has it already. */
void log_init(const char *name, bool named_by_journal, int level);
void log_set_level(int level);

void log_line(int level, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));
/* Whether it was written. */
bool log_ratelimited(struct ratelimit *limit, int level, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));
void log_die(const char *fmt, ...)
	__attribute__((noreturn, format(printf, 1, 2)));

/* Text of a library, of several lines. */
void log_lines(int level, const char *fmt, va_list ap)
	__attribute__((format(printf, 2, 0)));

#endif
