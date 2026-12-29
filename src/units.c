// SPDX-License-Identifier: GPL-2.0-or-later
/* unit(): the cgroups that exist when the programs are loaded. Those made
 * later are found by the programs of bpf/unit.bpf.c.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "units: " __VA_ARGS__
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "conf.h"
#include "link.h"
#include "map.h"
#include "publish.h"
#include "units.h"
#include "lib/log.h"

static unsigned int noted;

static __u64 unit_bits(const char *name)
{
	size_t i;

	for (i = 0; i < conf->nunits; i++)
		if (!strcmp(conf->units[i].name.s, name))
			return conf->units[i].bits;
	return 0;
}

static bool cgroup_id(const char *path, __u64 *id)
{
	union {
		struct file_handle handle;
		char room[sizeof(struct file_handle) + sizeof(*id)];
	} h = { .handle.handle_bytes = sizeof(*id) };
	int mount;

	if (name_to_handle_at(AT_FDCWD, path, &h.handle, &mount, 0))
		return false;
	memcpy(id, h.handle.f_handle, sizeof(*id));
	return true;
}

/* cgroup_rmdir() may have come for a cgroup before it was put in the table:
 * the kernel takes the directory away first, so it is looked at once more.
 */
static void note_cgroup(const char *path, __u64 bits)
{
	__u64 id, now;

	if (!cgroup_id(path, &id))
		return;
	if (!publish_once(bpf_map__fd(skel->maps.by_cgroup), &id, &bits) &&
	    errno != EEXIST)
		die("map by_cgroup: %s", strerror(errno));
	noted++;
	pr_debug("%s", path);
	if (!cgroup_id(path, &now) || now != id)
		bpf_map_delete_elem(bpf_map__fd(skel->maps.by_cgroup), &id);
}

/* As cgroup_mkdir() judges: by the names on the path, and no path that may
 * have been cut short there.
 */
static void find_cgroups(char *path, __u64 bits)
{
	size_t len = strlen(path);
	DIR *dir = opendir(path);
	struct dirent *e;
	__u64 below;

	if (!dir && errno != ENOENT)
		die("%s: %s", path, strerror(errno));
	while (dir && (e = readdir(dir))) {
		if (e->d_type != DT_DIR || !strcmp(e->d_name, ".") ||
		    !strcmp(e->d_name, "..") ||
		    len - strlen(CGROUP) + 1 + strlen(e->d_name) >=
			    CGROUP_PATH - 1)
			continue;
		snprintf(path + len, sizeof(CGROUP) + CGROUP_PATH - len, "/%s",
			 e->d_name);
		below = bits | unit_bits(e->d_name);
		if (below)
			note_cgroup(path, below);
		find_cgroups(path, below);
		path[len] = 0;
	}
	if (dir)
		closedir(dir);
}

/* The cgroups of the units that are already there. The kernel makes a cgroup
 * visible a moment after it calls cgroup_mkdir() for it, and holds its cgroup
 * lock from before the one until after the other. The query waits for that
 * lock, so that a cgroup made too early for cgroup_mkdir() is found here.
 */
void units_find(int cgroup)
{
	char path[sizeof(CGROUP) + CGROUP_PATH] = CGROUP;
	__u32 n = 0;

	link_attach(skel->progs.cgroup_mkdir, AT_TRACE, 0, "cgroup_mkdir");
	link_attach(skel->progs.cgroup_rmdir, AT_TRACE, 0, "cgroup_rmdir");
	if (bpf_prog_query(cgroup, BPF_CGROUP_INET_SOCK_CREATE, 0, NULL, NULL,
			   &n))
		die(CGROUP ": %s", strerror(errno));
	find_cgroups(path, 0);
	pr_info("found %u cgroups of %zu units", noted, conf->nunits);
}
