// SPDX-License-Identifier: GPL-2.0-or-later
/* Pinned objects, see pin.h. */
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include "pin.h"
#include "lib/log.h"

static int open_with(const char *name, __u32 flags)
{
	LIBBPF_OPTS(bpf_obj_get_opts, opts, .file_flags = flags);
	char path[64];
	int fd;

	if (access(PIN_DIR, F_OK)) {
		if (errno == ENOENT)
			die("bpfroute is not running");
		die(PIN_DIR ": %s%s", strerror(errno),
		    geteuid() ? " (you must be root)" : "");
	}
	snprintf(path, sizeof(path), PIN_DIR "/%s", name);
	fd = bpf_obj_get_opts(path, &opts);
	if (fd < 0)
		die("%s: %s", path, strerror(errno));
	return fd;
}

int pin_open(const char *name)
{
	return open_with(name, 0);
}

int pin_open_readonly(const char *name)
{
	return open_with(name, BPF_F_RDONLY);
}

int pin_clear(const char *path)
{
	DIR *dir = opendir(path);
	struct dirent *e;
	int n = 0;

	if (!dir)
		return 0;
	while ((e = readdir(dir)))
		if (e->d_type == DT_REG)
			n += !unlinkat(dirfd(dir), e->d_name, 0);
	closedir(dir);
	return n;
}

void pin_remove_dir(const char *path)
{
	pin_clear(path);
	if (rmdir(path) && errno != ENOENT)
		die("%s: %s", path, strerror(errno));
}
