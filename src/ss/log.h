/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef LOG_H
#define LOG_H

#include <stdbool.h>
#include <syslog.h>

/* As in the kernel's printk.h, a file defines pr_fmt() before its includes to
 * put the name of its part in front of what it has to say.
 */
#ifndef pr_fmt
#define pr_fmt(fmt) fmt
#endif

#define die(fmt, ...) log_die(pr_fmt(fmt), ##__VA_ARGS__)
#define pr_warn(fmt, ...) log_line(LOG_WARNING, pr_fmt(fmt), ##__VA_ARGS__)
#define pr_info(fmt, ...) log_line(LOG_INFO, pr_fmt(fmt), ##__VA_ARGS__)
#define pr_debug(fmt, ...) log_line(LOG_DEBUG, pr_fmt(fmt), ##__VA_ARGS__)

#define pr_warn_ratelimited(fmt, ...)                 \
	do {                                          \
		static struct ratelimit limit;        \
                                                      \
		if (log_allowed(&limit, LOG_WARNING)) \
			pr_warn(fmt, ##__VA_ARGS__);  \
	} while (0)
#define pr_info_ratelimited(fmt, ...)                \
	do {                                         \
		static struct ratelimit limit;       \
                                                     \
		if (log_allowed(&limit, LOG_INFO))   \
			pr_info(fmt, ##__VA_ARGS__); \
	} while (0)

struct ratelimit {
	long since;
	unsigned int printed;
	unsigned int missed;
};

extern const char *const log_levels[];

void log_init(void);
void log_set_level(int level);
void log_line(int level, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));
void log_die(const char *fmt, ...)
	__attribute__((noreturn, format(printf, 1, 2)));
bool log_allowed(struct ratelimit *limit, int level);

#endif
