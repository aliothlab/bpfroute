// SPDX-License-Identifier: GPL-2.0-or-later
/* Traffic of apps without network, which the system blocks before it reaches
 * the programs at the uplinks. It is only recorded for display. As the programs
 * run for each route lookup of all apps, they are only attached if there are
 * such apps.
 */
#define pr_fmt(...) "no-network: " __VA_ARGS__
#include <errno.h>
#include <string.h>
#include "blocked.h"
#include "map.h"
#include "lib/compiler.h"
#include "lib/log.h"

void blocked_record(bool on)
{
	static struct bpf_link *links[2];
	struct bpf_program *const programs[] = { skel->progs.blocked4,
						 skel->progs.blocked6 };
	size_t i;

	if (on == !!links[0])
		return;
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
