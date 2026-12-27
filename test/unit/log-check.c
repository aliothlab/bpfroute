// SPDX-License-Identifier: GPL-2.0-or-later
/* log-check: what reaches stderr, in the journal and elsewhere. */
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
#define pr_fmt(fmt) "part: " fmt
#include "../../src/log.c"
#include <sys/wait.h>

static int failed;
static char said[4096];
static int out = -1;

enum stream { NONE, ANOTHER, THIS };

static void to_pipe(enum stream stream, bool service)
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
	journal = false;
	most = LOG_WARNING;
	log_init(service);
}

static void expect(const char *what, const char *want)
{
	ssize_t n;

	dprintf(STDERR_FILENO, "$");
	n = read(out, said, sizeof(said) - 1);
	said[n > 0 ? n - 1 : 0] = '\0';
	if (strcmp(said, want)) {
		failed++;
		printf("# FAIL %s: \"%s\", not \"%s\"\n", what, said, want);
	}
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
	pr_warn_ratelimited("again %ld", (long)second);
}

int main(void)
{
	static const struct {
		const char *name, *line;
	} levels[] = {
		{ "err", "<3>part: a 1\n" },  { "warning", "<4>part: b\n" },
		{ "notice", "<5>part: c\n" }, { "info", "<6>part: d\n" },
		{ "debug", "<7>part: e\n" },
	};
	char want[128] = "";
	int i, status;
	pid_t pid;

	to_pipe(THIS, true);
	every_level();
	expect("the service in the journal",
	       "<3>part: a 1\n<4>part: b\n<5>part: c\n<6>part: d\n");
	for (i = 0; i < 5; i++) {
		strcat(want, levels[i].line);
		log_set_level(LOG_ERR + i);
		every_level();
		expect(levels[i].name, want);
		if (!log_levels[i] || strcmp(log_levels[i], levels[i].name))
			failed++;
	}
	if (log_levels[i])
		failed++;
	log_set_level(LOG_INFO);
	pr_warn("one\n\ntwo\n");
	expect("each line has its level", "<4>part: one\n<4>two\n");
	errno = ENOENT;
	pr_info("x");
	if (errno != ENOENT)
		failed++;
	expect("errno is left alone", "<6>part: x\n");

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
	       "<4>8 messages suppressed\n<4>part: again 31\n");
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

	to_pipe(THIS, false);
	every_level();
	expect("a command in the journal", "<3>part: a 1\n<4>part: b\n");
	to_pipe(ANOTHER, true);
	every_level();
	expect("a journal that is not this stream",
	       "bpfroute: part: a 1\nbpfroute: part: b\nbpfroute: part: c\nbpfroute: part: d\n");
	log_set_level(LOG_DEBUG);
	pr_debug("e");
	expect("nor there is debug left out if it is asked for",
	       "bpfroute: part: e\n");
	to_pipe(NONE, false);
	every_level();
	expect("a command on a terminal",
	       "bpfroute: part: a 1\nbpfroute: part: b\n");

	fflush(stdout);
	pid = fork();
	if (!pid)
		die("over");
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 1)
		failed++;
	expect("the last words", "bpfroute: part: over\n");

	printf("%s [LOG-01] what is said, and how\n", failed ? "not ok" : "ok");
	return failed != 0;
}
