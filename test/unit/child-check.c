// SPDX-License-Identifier: GPL-2.0-or-later
/* child-check: which processes are restarted, and when. Uses a simulated clock.
 */
#define _GNU_SOURCE
#include <signal.h>
#include "../../src/child.c"

static int64_t clock_ms = 1000;
static int64_t due;
static struct timers *waiting;
static struct timer *timer;
static int failed;
static bool good = true;
static char last[256];
static int level;

int64_t loop_now(void)
{
	return clock_ms;
}

void timers_add(struct timers *q)
{
	(void)q;
}

void timer_set(struct timers *q, struct timer *t)
{
	waiting = q;
	timer = t;
	due = clock_ms + q->ms;
}

void log_line(int at, const char *fmt, ...)
{
	va_list ap;

	level = at;
	va_start(ap, fmt);
	vsnprintf(last, sizeof(last), fmt, ap);
	va_end(ap);
}

bool log_ratelimited(struct ratelimit *l, int at, const char *fmt, ...)
{
	va_list ap;

	(void)l;
	level = at;
	va_start(ap, fmt);
	vsnprintf(last, sizeof(last), fmt, ap);
	va_end(ap);
	return true;
}

static void expect(const char *what, bool ok)
{
	if (!ok) {
		good = false;
		printf("# FAIL %s: <%d>%s, next start in %lld ms\n", what,
		       level, last, (long long)(due - clock_ms));
	}
}

static void done(const char *what)
{
	static int n;

	printf("%sok %d %s\n", good ? "" : "not ", ++n, what);
	failed += !good;
	good = true;
}

static bool room = true;
static int nstarted, nended;

static bool begin(struct supervised *s)
{
	pid_t pid;

	if (!room) {
		errno = EAGAIN;
		return false;
	}
	nstarted++;
	pid = child_fork(&s->child);
	if (!pid)
		for (;;)
			pause();
	return pid > 0;
}

static void end(struct supervised *s)
{
	(void)s;
	nended++;
}

/* It has run for this long when this signal ends it. */
static void die_after(struct supervised *s, int64_t ms, int sig)
{
	pid_t pid = s->child.pid;
	siginfo_t info;

	clock_ms += ms;
	due = 0;
	last[0] = '\0';
	kill(pid, sig);
	waitid(P_PID, pid, &info, WEXITED | WNOWAIT);
	children_reap();
}

static void fire(void)
{
	clock_ms = due;
	due = 0;
	waiting->fire(timer);
}

static void rules(void)
{
	static const char no_room[] =
		"one: failed to start: Resource temporarily unavailable, retrying in 5 s";
	struct supervised s = { .name = "one",
				.start = begin,
				.ended = end,
				.again = 1,
				.early = 5 };
	struct supervised once = { .name = "two", .start = begin, .again = 5 };

	supervise(&s);
	expect("started immediately", nstarted == 1 && s.child.pid && !due);
	die_after(&s, 10000, SIGABRT);
	expect("killed after ten seconds",
	       due == clock_ms + 1000 && nended == 1 && !s.child.pid &&
		       level == LOG_WARNING &&
		       !strcmp(last,
			       "one: terminated by signal SIGABRT, restarting in 1 s"));
	fire();
	expect("restarted", nstarted == 2 && s.child.pid);
	die_after(&s, 9999, SIGKILL);
	expect("killed by something else",
	       due == clock_ms + 1000 &&
		       !strcmp(last,
			       "one: terminated by signal SIGKILL, restarting in 1 s"));
	fire();
	die_after(&s, 9999, SIGABRT);
	expect("killed just before ten seconds",
	       due == clock_ms + 5000 &&
		       !strcmp(last,
			       "one: terminated by signal SIGABRT, restarting in 5 s"));
	room = false;
	fire();
	expect("fork() fails", due == clock_ms + 5000 && !s.child.pid &&
				       level == LOG_WARNING &&
				       !strcmp(last, no_room));
	room = true;
	fire();
	expect("fork() succeeds again", nstarted == 4 && s.child.pid);

	supervise(&once);
	die_after(&once, 9999, SIGABRT);
	expect("killed, not to be restarted",
	       !due && level == LOG_ERR &&
		       !strcmp(last,
			       "two: terminated by signal SIGABRT, not restarting"));
	expect("the other process still runs", s.child.pid && nended == 3);
	die_after(&s, 10000, SIGABRT);
	expect("and its exit is still reported", nended == 4 && !s.child.pid);
}

int main(void)
{
	rules();
	done("[CHILD-01] restart of child processes and its delay");
	return failed != 0;
}
