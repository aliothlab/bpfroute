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

static bool loaded;

void endings_say(void)
{
	static const struct ending none;
	struct ending e, first;
	struct timespec now;
	__u32 i, at = 0;
	int fd;

	if (!loaded)
		return;
	fd = bpf_map__fd(skel->maps.endings);
	clock_gettime(CLOCK_BOOTTIME, &now);
	/* the oldest of those that are left, until there is none */
	for (;;) {
		first.at = 0;
		for (i = 0; i < ENDINGS; i++)
			if (!bpf_map_lookup_elem(fd, &i, &e) && e.at &&
			    (!first.at || e.at < first.at)) {
				first = e;
				at = i;
			}
		if (!first.at || bpf_map_update_elem(fd, &at, &none, 0))
			return;
		pr_warn("process %u (%s) ended by SIG%s of process %u (%s), user %u, a child of %s, %lld s ago",
			first.pid, first.name, sigabbrev_np(first.sig) ?: "RT",
			first.by_pid, first.by, first.by_uid, first.parent,
			(long long)now.tv_sec - first.at);
	}
}

void endings_service(pid_t pid)
{
	if (loaded)
		skel->bss->kept[0] = pid;
	endings_say();
}

void endings_start(void)
{
	loaded = true;
	skel->bss->kept[1] = getpid();
	link_attach(skel->progs.ended_by, AT_TRACE, 0, "ended_by");
	endings_service(service_pid());
}
