// SPDX-License-Identifier: GPL-2.0-or-later
/* Traffic of apps without network, which the system blocks before it reaches
 * the programs at the uplinks: connections, and DNS lookups, see lookups.c. It
 * is only recorded for display. As this takes some time for each route lookup
 * and each DNS lookup of all apps, it is only done if there are such apps.
 */
#define pr_fmt(...) "no-network: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include "blocked.h"
#include "child.h"
#include "map.h"
#include "lib/compiler.h"
#include "lib/log.h"

#define LOOKUPS "./lookups"

static bool recording;

static void record_connections(bool on)
{
	static struct bpf_link *links[2];
	struct bpf_program *const programs[] = { skel->progs.blocked4,
						 skel->progs.blocked6 };
	size_t i;

	for (i = 0; i < ARRAY_SIZE(links); i++) {
		if (!on) {
			bpf_link__destroy(links[i]);
			links[i] = NULL;
			continue;
		}
		links[i] = bpf_program__attach(programs[i]);
		if (!links[i])
			pr_warn("%s: %s, blocked connections are not shown",
				bpf_program__name(programs[i]),
				strerror(errno));
	}
}

static void __noreturn exec_lookups(void)
{
	int program = bpf_program__fd(skel->progs.blocked_lookup);
	char number[16], *const argv[] = { (char *)"lookups", number, NULL };
	sigset_t none;

	prctl(PR_SET_PDEATHSIG, SIGKILL);
	sigemptyset(&none);
	sigprocmask(SIG_SETMASK, &none, NULL);
	snprintf(number, sizeof(number), "%d", program);
	if (!fcntl(program, F_SETFD, 0))
		execv(LOOKUPS, argv);
	die(LOOKUPS ": %s", strerror(errno));
}

static bool start_lookups(struct supervised *s)
{
	pid_t pid;

	/* terminated by record_lookups() */
	if (!recording)
		return true;
	pid = child_fork(&s->child);
	if (!pid)
		exec_lookups();
	return pid > 0;
}

static void record_lookups(void)
{
	/* a failure after a short time is unlikely to be temporary */
	static struct supervised lookups = { .name = "lookups",
					     .start = start_lookups,
					     .again = 1,
					     .early = 60 };
	static bool supervised;

	if (supervised)
		supervise_again(&lookups);
	else
		supervise(&lookups);
	supervised = true;
}

void blocked_record(bool on)
{
	if (on == recording)
		return;
	recording = on;
	record_connections(on);
	record_lookups();
}
