// SPDX-License-Identifier: GPL-2.0-or-later
/* The outbound "no-network". The BPF programs reject all traffic of these apps,
 * but the system still reports a network to them, so many apps keep retrying.
 * NoNetwork.java therefore also marks them in ConnectivityService as apps that
 * may only use a VPN. As there is no VPN for them, the system reports that there
 * is no network and blocks them as well.
 *
 * This interface is not part of the SDK. Before it is used, NoNetwork.java is
 * therefore executed without a UID, which only checks that it works. If it does
 * not, now or later, the apps are only rejected, and the app says so.
 *
 * ConnectivityService counts how often a UID has been marked, and loses all
 * marks when system_server restarts. STATE contains what it has been told, one
 * entry per line: the instance of system_server, "yes" or "no" if it is known
 * whether the interface works, the ranges of UIDs, and "end" after NoNetwork.java
 * has succeeded. Without "end", it is unknown which UIDs are marked.
 *
 * The rules decide which UIDs these are, see blocks() in the BPF programs. If
 * this outbound is the default, there are only a few ranges between the other
 * apps, and an app that is installed later is already marked.
 */
#define pr_fmt(...) "no-network: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <sys/prctl.h>
#include <sys/system_properties.h>
#include <sys/wait.h>
#include "apps.h"
#include "blocked.h"
#include "child.h"
#include "map.h"
#include "no_network.h"
#include "note.h"
#include "replace.h"
#include "bpf/android.h"
#include "lib/log.h"
#include "lib/strscpy.h"

#define STATE RUN_DIR "/no-network"
/* runs a class from the file in CLASSPATH */
#define APP_PROCESS "/system/bin/app_process"
#define CLASS_FILE "./no-network.dex"
/* number of starts of system_server since boot: SystemServer.java */
#define START_COUNT "sys.system_server.start_count"
/* Timeouts in seconds. The daemon does not wait, and system_server may still be
 * starting.
 */
#define UPDATE_TIMEOUT 120
#define RESET_TIMEOUT 20

struct range_set {
	struct blocked_range *ranges;
	size_t n;
};

struct marks {
	char instance[128]; /* see read_instance() */
	enum known supported;
	struct range_set apps;
	bool confirmed;
};

static bool range_set_contains(const struct range_set *set,
			       const struct blocked_range *range)
{
	size_t i;

	for (i = 0; i < set->n; i++)
		if (!memcmp(&set->ranges[i], range, sizeof(*range)))
			return true;
	return false;
}

static void range_set_add(struct range_set *set,
			  const struct blocked_range *range)
{
	if (range_set_contains(set, range))
		return;
	/* double the capacity at each power of two */
	if (!(set->n & (set->n - 1))) {
		set->ranges = reallocarray(set->ranges, set->n ? 2 * set->n : 1,
					   sizeof(*set->ranges));
		if (!set->ranges)
			die("out of memory");
	}
	set->ranges[set->n++] = *range;
}

static void range_set_clear(struct range_set *set)
{
	free(set->ranges);
	*set = (struct range_set){};
}

/* A range as text: UID, or UID-UID. */
static const char *range_text(const struct blocked_range *range)
{
	static char text[24];

	if (range->from == range->to)
		snprintf(text, sizeof(text), "%u", range->from);
	else
		snprintf(text, sizeof(text), "%u-%u", range->from, range->to);
	return text;
}

static bool range_parse(const char *text, struct blocked_range *range)
{
	char *end;

	range->from = strtoul(text, &end, 10);
	range->to = *end == '-' ? strtoul(end + 1, NULL, 10) : range->from;
	return end != text;
}

/* Identify the running instance of system_server by the boot ID and the number of
 * its starts, as a line of STATE. Returns false if it has not been started yet.
 */
static bool read_instance(char *instance, size_t size)
{
	char boot[40] = "", count[PROP_VALUE_MAX];
	int fd;

	if (__system_property_get(START_COUNT, count) <= 0)
		return false;
	fd = open(BOOT_ID, O_RDONLY | O_CLOEXEC);
	if (fd < 0 || read(fd, boot, sizeof(boot) - 1) <= 0)
		die(BOOT_ID ": %s", strerror(errno));
	close(fd);
	/* the boot ID ends with a newline */
	snprintf(instance, size, "%s %s", count, boot);
	return true;
}

static void marks_read(struct marks *marks)
{
	FILE *f = fopen(STATE, "re");
	struct blocked_range range;
	char line[32];

	*marks = (struct marks){ .confirmed = true };
	if (!f)
		return;
	marks->confirmed = false;
	if (!fgets(marks->instance, sizeof(marks->instance), f))
		goto close_file;
	while (fgets(line, sizeof(line), f)) {
		if (range_parse(line, &range))
			range_set_add(&marks->apps, &range);
		else if (!strcmp(line, "yes\n"))
			marks->supported = YES;
		else if (!strcmp(line, "no\n"))
			marks->supported = NO;
		else
			marks->confirmed = !strcmp(line, "end\n");
	}
close_file:
	fclose(f);
}

static void marks_write(const struct marks *marks)
{
	char *text;
	size_t len, i;
	FILE *f;

	if (!marks->apps.n && marks->supported == UNKNOWN) {
		unlink(STATE);
		return;
	}
	f = open_memstream(&text, &len);
	if (!f)
		die("out of memory");
	fputs(marks->instance, f);
	if (marks->supported != UNKNOWN)
		fputs(marks->supported == YES ? "yes\n" : "no\n", f);
	for (i = 0; i < marks->apps.n; i++)
		fprintf(f, "%s\n", range_text(&marks->apps.ranges[i]));
	if (marks->confirmed)
		fputs("end\n", f);
	if (fclose(f))
		die("out of memory");
	replace_write(STATE, text, len);
	replace_done(STATE);
	free(text);
}

struct arguments {
	char **argv;
	size_t n;
};

/* Append the ranges that are not in except, unless it is NULL. */
static void arguments_add(struct arguments *args, char sign,
			  const struct range_set *set,
			  const struct range_set *except)
{
	size_t i;

	for (i = 0; i < set->n; i++)
		if ((!except || !range_set_contains(except, &set->ranges[i])) &&
		    asprintf(&args->argv[args->n++], "%c%s", sign,
			     range_text(&set->ranges[i])) < 0)
			die("out of memory");
}

/* Arguments of NoNetwork.java that change the marks to these ranges. New ranges
 * are added first, so that apps which are in an old and a new one do not see a
 * network in between. Unconfirmed marks are removed and set again: removing a
 * mark that is not set has no effect.
 */
static char **arguments_new(const struct marks *marks,
			    const struct range_set *apps)
{
	struct arguments args = { .n = 0 };
	const struct range_set *old = &marks->apps;

	args.argv = calloc(old->n + apps->n + 4, sizeof(*args.argv));
	if (!args.argv)
		die("out of memory");
	args.argv[args.n++] = strdup("app_process");
	args.argv[args.n++] = strdup("/");
	args.argv[args.n++] = strdup("NoNetwork");
	if (marks->confirmed) {
		arguments_add(&args, '+', apps, old);
		arguments_add(&args, '-', old, apps);
	} else {
		arguments_add(&args, '-', old, NULL);
		arguments_add(&args, '+', apps, NULL);
	}
	return args.argv;
}

static bool arguments_empty(char *const argv[])
{
	return !argv[3];
}

static void arguments_free(char **argv)
{
	char **arg;

	for (arg = argv; *arg; arg++)
		free(*arg);
	free(argv);
}

static void __noreturn exec_app_process(char *const argv[], int timeout_s)
{
	int null = open("/dev/null", O_RDWR | O_CLOEXEC);
	sigset_t none;

	prctl(PR_SET_PDEATHSIG, SIGKILL);
	sigemptyset(&none);
	sigprocmask(SIG_SETMASK, &none, NULL);
	alarm(timeout_s);
	if (null >= 0 && dup2(null, STDIN_FILENO) >= 0 &&
	    dup2(null, STDOUT_FILENO) >= 0 && dup2(null, STDERR_FILENO) >= 0 &&
	    !setenv("CLASSPATH", CLASS_FILE, true))
		execv(APP_PROCESS, argv);
	_exit(1);
}

static bool started;
static struct child child;
/* the state after the running child has succeeded */
static struct marks requested;
/* no_network_update() was called while the child was running */
static bool outdated;

/* The state in this instance of system_server. */
static void marks_read_current(struct marks *marks, const char *instance)
{
	marks_read(marks);
	if (!strcmp(marks->instance, instance))
		return;
	range_set_clear(&marks->apps);
	marks->supported = UNKNOWN;
	marks->confirmed = true;
	strscpy(marks->instance, instance, sizeof(marks->instance));
}

/* Marked apps are blocked by the system. */
static void record_blocked(const struct marks *marks)
{
	blocked_record(marks->supported == YES && marks->apps.n);
}

static void on_child_exit(struct child *c, int status)
{
	char instance[sizeof(requested.instance)], reason[CHILD_STATUS];
	struct marks marks;

	(void)c;
	marks_read_current(&marks, requested.instance);
	if (status)
		pr_warn("app_process %s: the apps are rejected, but still see a network",
			child_status_str(status, reason));
	/* It is only terminated by a signal after a timeout, which may have
	 * other causes.
	 */
	if (status && WIFEXITED(status)) {
		/* marks that were set nevertheless have to be removed */
		outdated |= marks.supported != NO;
		marks.supported = NO;
		marks_write(&marks);
		record_blocked(&marks);
	} else if (!status && read_instance(instance, sizeof(instance))) {
		/* If system_server restarted in the meantime, it is unknown
		 * which instance received the request.
		 */
		requested.confirmed = !strcmp(requested.instance, instance);
		strscpy(requested.instance, instance,
			sizeof(requested.instance));
		outdated |= !requested.confirmed || marks.supported == UNKNOWN;
		marks_write(&requested);
		record_blocked(&requested);
	}
	range_set_clear(&marks.apps);
	if (outdated)
		no_network_update();
}

static void add_blocked(void *ctx, int user)
{
	LIBBPF_OPTS(bpf_test_run_opts, run,
		    .ctx_size_in = sizeof(struct blocked_range));
	struct blocked_range r = { .from = user * PER_USER + FIRST_SYSTEM };
	const __u32 end = user * PER_USER + FIRST_SANDBOX;

	run.ctx_in = &r;
	for (; r.from < end; r.from = r.to + 1) {
		r.to = end - 1;
		if (bpf_prog_test_run_opts(
			    bpf_program__fd(skel->progs.blocked_range), &run))
			die("BPF_PROG_RUN: %s", strerror(errno));
		if (!run.retval)
			break;
		range_set_add(ctx, &r);
	}
}

void no_network_update(void)
{
	struct marks marks;
	char **argv;
	size_t i;

	outdated = child.pid;
	/* While starting, system_server writes the list of packages, which
	 * calls this function again.
	 */
	if (!started || child.pid ||
	    !read_instance(requested.instance, sizeof(requested.instance)))
		return;
	marks_read_current(&marks, requested.instance);
	range_set_clear(&requested.apps);
	if (marks.supported == YES)
		apps_users(add_blocked, &requested.apps);
	requested.supported = marks.supported == NO ? NO : YES;
	argv = arguments_new(&marks, &requested.apps);
	if (!arguments_empty(argv)) {
		for (i = 0; i < requested.apps.n; i++)
			range_set_add(&marks.apps, &requested.apps.ranges[i]);
		marks.confirmed = false;
		marks_write(&marks);
	}
	/* without a UID, it checks whether the interface works */
	if (!arguments_empty(argv) || marks.supported == UNKNOWN) {
		child.exited = on_child_exit;
		if (!child_fork(&child))
			exec_app_process(argv, UPDATE_TIMEOUT);
	} else {
		record_blocked(&marks);
	}
	arguments_free(argv);
	range_set_clear(&marks.apps);
}

enum known no_network_supported(void)
{
	char instance[sizeof(requested.instance)];
	struct marks marks;

	if (!read_instance(instance, sizeof(instance)))
		return UNKNOWN;
	marks_read_current(&marks, instance);
	range_set_clear(&marks.apps);
	return marks.supported;
}

void no_network_start(void)
{
	started = true;
	no_network_update();
}

void no_network_reset(void)
{
	char instance[sizeof(requested.instance)];
	struct marks marks;
	int status = 0;
	char **argv;
	pid_t pid;

	marks_read(&marks);
	if (marks.apps.n && read_instance(instance, sizeof(instance)) &&
	    !strcmp(instance, marks.instance)) {
		argv = arguments_new(&marks, &(struct range_set){});
		pid = fork();
		if (!pid)
			exec_app_process(argv, RESET_TIMEOUT);
		while (pid > 0 && waitpid(pid, &status, 0) < 0 &&
		       errno == EINTR)
			;
		if (pid < 0 || status)
			note("failed to restore the network of some apps, restart the phone");
		arguments_free(argv);
	}
	range_set_clear(&marks.apps);
	marks.confirmed = true;
	marks_write(&marks);
}
