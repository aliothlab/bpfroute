// SPDX-License-Identifier: GPL-2.0-or-later
/* log-check: output on stderr, connected to the journal and to anything else.
 */
#include <time.h>
#include <stdio.h>

static time_t second = 1;

static int clock_now(clockid_t clock, struct timespec *ts)
{
	(void)clock;
	*ts = (struct timespec){ .tv_sec = second };
	return 0;
}

#define clock_gettime clock_now
#define pr_fmt(...) "part: " __VA_ARGS__
#include "../../src/lib/compiler.h"
#include "../../src/lib/log.c"
#include "../../src/lib/strscpy.h"
#include <sys/wait.h>

static int failed;
static bool good = true;
static char said[16384];
static int out = -1;

enum stream { NONE, ANOTHER, THIS };

static void to_pipe(enum stream stream, const char *name, bool named_by_journal,
		    int level)
{
	char value[64];
	struct stat st;
	int p[2];

	if (pipe(p) || dup2(p[1], STDERR_FILENO) < 0 ||
	    fstat(STDERR_FILENO, &st))
		abort();
	close(p[1]);
	if (out >= 0)
		close(out);
	out = p[0];
	snprintf(value, sizeof(value), "%lu:%lu", (unsigned long)st.st_dev,
		 (unsigned long)st.st_ino + (stream == ANOTHER));
	if (stream)
		setenv("JOURNAL_STREAM", value, 1);
	else
		unsetenv("JOURNAL_STREAM");
	log_init(name, named_by_journal, level);
}

static void expect(const char *what, const char *want)
{
	ssize_t n;

	dprintf(STDERR_FILENO, "$");
	n = read(out, said, sizeof(said) - 1);
	said[n > 0 ? n - 1 : 0] = '\0';
	if (strcmp(said, want)) {
		good = false;
		printf("# FAIL %s: \"%s\", not \"%s\"\n", what, said, want);
	}
}

static void done(const char *name)
{
	printf("%s %s\n", good ? "ok" : "not ok", name);
	failed += !good;
	good = true;
}

static void every_level(void)
{
	pr_err("a %d", 1);
	pr_warn("b");
	pr_notice("c");
	pr_info("d");
	pr_debug("e");
}

static void limited(void)
{
	pr_ratelimited(LOG_WARNING, "again %ld", (long)second);
}

static void levels(void)
{
	static const struct {
		const char *name, *line;
	} levels[] = {
		{ "err", "<3>part: a 1\n" },  { "warning", "<4>part: b\n" },
		{ "notice", "<5>part: c\n" }, { "info", "<6>part: d\n" },
		{ "debug", "<7>part: e\n" },
	};
	char want[128] = "";
	size_t len = 0;
	int i;

	to_pipe(THIS, "daemon", true, LOG_INFO);
	every_level();
	expect("in the journal, which has the name",
	       "<3>part: a 1\n<4>part: b\n<5>part: c\n<6>part: d\n");
	for (i = 0; i < 5; i++) {
		strscpy(want + len, levels[i].line, sizeof(want) - len);
		len = strlen(want);
		log_set_level(LOG_ERR + i);
		every_level();
		expect(levels[i].name, want);
		if (!log_levels[i] || strcmp(log_levels[i], levels[i].name))
			good = false;
	}
	if (log_levels[i])
		good = false;

	to_pipe(THIS, "child", false, LOG_INFO);
	every_level();
	expect("in the journal, which has the name of another",
	       "<3>child: part: a 1\n<4>child: part: b\n<5>child: part: c\n<6>child: part: d\n");
	to_pipe(THIS, "daemon", true, LOG_WARNING);
	every_level();
	expect("a command in the journal", "<3>part: a 1\n<4>part: b\n");
	to_pipe(ANOTHER, "daemon", true, LOG_INFO);
	every_level();
	expect("a journal that is not this stream",
	       "daemon: part: a 1\ndaemon: part: b\ndaemon: part: c\ndaemon: part: d\n");
	log_set_level(LOG_DEBUG);
	pr_debug("e");
	expect("nor there is debug left out if it is asked for",
	       "daemon: part: e\n");
	to_pipe(NONE, "daemon", true, LOG_WARNING);
	every_level();
	expect("a command on a terminal",
	       "daemon: part: a 1\ndaemon: part: b\n");
	to_pipe(NONE, "child", false, LOG_WARNING);
	pr_warn("b");
	expect("the other on a terminal", "child: part: b\n");
}

static void errno_and_die(void)
{
	int status;
	pid_t pid;

	to_pipe(NONE, "daemon", true, LOG_INFO);
	errno = ENOENT;
	pr_info("x");
	if (errno != ENOENT)
		good = false;
	expect("errno is left alone", "daemon: part: x\n");

	fflush(stdout);
	pid = fork();
	if (!pid)
		die("over");
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 1)
		good = false;
	expect("the last line", "daemon: part: over\n");
}

static void limits(void)
{
	struct ratelimit first = {}, second_reason = {}, other = {};
	int i, written = 0;

	to_pipe(THIS, "daemon", true, LOG_INFO);
	second = 1;
	for (i = 0; i < 10; i++)
		limited();
	expect("three lines and no more",
	       "<4>part: again 1\n<4>part: again 1\n<4>part: again 1\n");
	second = 30;
	limited();
	expect("nor within half a minute", "");
	second = 31;
	limited();
	expect("then how many were left out",
	       "<4>part: again 31, 8 similar messages suppressed\n");
	second = 100;
	limited();
	expect("nothing was left out", "<4>part: again 100\n");
	second = 200;
	log_set_level(LOG_ERR);
	for (i = 0; i < 10; i++)
		limited();
	log_set_level(LOG_WARNING);
	limited();
	second = 300;
	limited();
	expect("what the level leaves out is not counted",
	       "<4>part: again 200\n<4>part: again 300\n");

	for (i = 0; i < 100; i++) {
		log_ratelimited(&first, LOG_WARNING, "a");
		if (i == 50)
			log_ratelimited(&second_reason, LOG_WARNING, "b");
	}
	for (i = 0; i < 3; i++)
		log_ratelimited(&other, LOG_WARNING, "c");
	expect("one that repeats does not silence another",
	       "<4>a\n<4>a\n<4>a\n<4>b\n<4>c\n<4>c\n<4>c\n");
	second = 330;
	log_ratelimited(&second_reason, LOG_WARNING, "b");
	log_ratelimited(&first, LOG_WARNING, "a");
	log_ratelimited(&other, LOG_WARNING, "c");
	expect("each counts its own",
	       "<4>b\n<4>a, 97 similar messages suppressed\n<4>c\n");

	second = 400;
	for (i = 0; i < 6; i++)
		written |= log_ratelimited(&other, LOG_WARNING, "d") << i;
	second = 500;
	log_set_level(LOG_ERR);
	written |= log_ratelimited(&other, LOG_WARNING, "d") << i;
	log_set_level(LOG_WARNING);
	expect("who asks is told which were written",
	       written == 7 ? "<4>d\n<4>d\n<4>d\n" : "something else");
}

static void __printf(1, 2) library(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	log_lines(LOG_WARNING, fmt, ap);
	va_end(ap);
}

/* Names received from a peer. */
static void foreign(void)
{
	static const int lengths[] = { 1023, 1024, 5000 };
	static char text[5001], want[1100];
	unsigned int i;

	to_pipe(THIS, "daemon", true, LOG_INFO);
	log_line(LOG_INFO, "name %s", "a\n<3>b\r\033[2J\x7f\t\x01");
	expect("a line stays one line, at its level",
	       "<6>name a?<3>b??[2J???\n");
	log_line(LOG_INFO, "%s", "\xc3\xa9");
	expect("what is above ASCII stays", "<6>\xc3\xa9\n");
	for (i = 0; i < 3; i++) {
		memset(text, 'x', lengths[i]);
		text[lengths[i]] = '\0';
		log_line(LOG_INFO, "%s", text);
		snprintf(want, sizeof(want), "<6>%.1023s\n", text);
		expect("a long one is cut", want);
	}
	library("one\n\n%s\nthree\n", "two");
	expect("each line of a library has its level",
	       "<4>one\n<4>two\n<4>three\n");
}

int main(void)
{
	levels();
	errno_and_die();
	done("[LOG-01] which lines are written, and what they begin with");
	limits();
	done("[LOG-17] what repeats is limited by object and reason");
	foreign();
	done("[LOG-18] one event is one line, whatever it is about");
	return failed != 0;
}
