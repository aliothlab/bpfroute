// SPDX-License-Identifier: GPL-2.0-or-later
#define pr_fmt(...) "service: " __VA_ARGS__
#include <errno.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include "endings.h"
#include "link.h"
#include "map.h"
#include "service.h"
#include "bpf/android.h"
#include "lib/log.h"

/* Uses the pinned maps by path, because the service process does not load the
 * programs.
 */
void endings_say(void)
{
	static const struct ending none;
	struct ending e, first;
	struct timespec now;
	__u32 i, at = 0;
	int fd = bpf_obj_get(PIN_DIR "/endings");

	if (fd < 0)
		return;
	clock_gettime(CLOCK_BOOTTIME, &now);
	/* log the entries in order of time */
	for (;;) {
		first.at = 0;
		for (i = 0; i < ENDINGS; i++)
			if (!bpf_map_lookup_elem(fd, &i, &e) && e.at &&
			    (!first.at || e.at < first.at)) {
				first = e;
				at = i;
			}
		if (!first.at || bpf_map_update_elem(fd, &at, &none, 0))
			break;
		pr_warn("process %u (%s) ended by SIG%s of process %u (%s), user %u, a child of %s, %lld s ago",
			first.pid, first.name, sigabbrev_np(first.sig) ?: "RT",
			first.by_pid, first.by, first.by_uid, first.parent,
			(long long)now.tv_sec - first.at);
	}
	close(fd);
}

static void note(int of, pid_t pid)
{
	int fd = bpf_obj_get(PIN_DIR "/noted_of");

	if (fd < 0)
		return;
	if (bpf_map_update_elem(fd, &of, &pid, 0))
		pr_warn("map noted_of: %s", strerror(errno));
	close(fd);
}

void endings_note(int of)
{
	note(of, getpid());
	endings_say();
}

void endings_start(void)
{
	link_attach(skel->progs.ended_by, AT_TRACE, 0, "ended_by");
	note(ENDING_SERVICE, service_pid());
	endings_note(ENDING_DAEMON);
}
