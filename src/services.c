// SPDX-License-Identifier: GPL-2.0-or-later
/* Names of services, by cgroup ID. */
#include <dirent.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "services.h"
#include "tab.h"
#include "units.h"
#include "bpf/config.h"

/* Limits for a search. A service with a delegated cgroup may create any number
 * of cgroups at any depth.
 */
#define CGROUP_DEPTH 24
#define CGROUPS_SEEN 8192
#define CGROUP_OPEN (O_RDONLY | O_DIRECTORY | O_CLOEXEC)

struct service {
	char name[UNIT_NAME];
};

static struct tab services;

/* Search for a cgroup below a directory, by inode number, which is the cgroup
 * ID. The innermost service on the path is used. Closes fd.
 */
static bool find_cgroup(int fd, uint64_t cgroup, struct service *s, int depth,
			int *left)
{
	DIR *dir = fd < 0 ? NULL : fdopendir(fd);
	const struct dirent *e;
	bool found = false;
	size_t len;
	int below;

	while (dir && !found && *left > 0 && (e = readdir(dir))) {
		if (e->d_type != DT_DIR || !strcmp(e->d_name, ".") ||
		    !strcmp(e->d_name, ".."))
			continue;
		--*left;
		found = e->d_ino == cgroup;
		if (!found && depth) {
			below = openat(dirfd(dir), e->d_name, CGROUP_OPEN);
			found = find_cgroup(below, cgroup, s, depth - 1, left);
		}
		len = strlen(e->d_name);
		if (found && !s->name[0] && len > strlen(".service") &&
		    !strcmp(e->d_name + len - strlen(".service"), ".service"))
			snprintf(s->name, sizeof(s->name), "%s", e->d_name);
	}
	if (dir)
		closedir(dir);
	return found;
}

/* Cgroup IDs are not reused and cgroups cannot be moved, so results are cached
 * and remain valid after the cgroup is gone.
 */
const char *service_of(uint64_t cgroup)
{
	int left = CGROUPS_SEEN;
	struct service *s;

	if (!cgroup)
		return NULL;
	if (!services.cap)
		tab_init(&services, 1024, sizeof(cgroup), sizeof(*s));
	s = tab_get(&services, &cgroup);
	if (!s) {
		s = tab_put(&services, &cgroup);
		find_cgroup(open(CGROUP, CGROUP_OPEN), cgroup, s, CGROUP_DEPTH,
			    &left);
	}
	return s->name;
}
