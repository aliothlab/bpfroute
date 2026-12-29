// SPDX-License-Identifier: GPL-2.0-or-later
/* Where the programs are attached: see link.h. */
#define pr_fmt(...) "load: " __VA_ARGS__
#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "link.h"
#include "map.h"
#include "pin.h"
#include "lib/log.h"

#define MAX_PINS 1024

/* the links of this configuration, while it is attached */
static char *wanted[MAX_PINS];
static int nwanted;
static int nexchanged;

/* The kernel lets go of an unpinned link only later; detaching is immediate. */
void link_unpin(const char *path)
{
	struct bpf_link *link = NULL;

	if (!access(path, F_OK))
		link = bpf_link__open(path);
	if (link) {
		bpf_link__detach(link);
		bpf_link__destroy(link);
	}
	unlink(path);
}

bool link_attach(struct bpf_program *prog, int how, int target, const char *fmt,
		 ...)
{
	struct bpf_link *link = NULL;
	char path[128] = LINK_DIR "/";
	va_list ap;
	bool ok;
	int err;

	va_start(ap, fmt);
	vsnprintf(path + strlen(path), sizeof(path) - strlen(path), fmt, ap);
	va_end(ap);
	if (starting) {
		if (nwanted == MAX_PINS)
			die("%s: too many links", path);
		wanted[nwanted] = strdup(strrchr(path, '/') + 1);
		if (!wanted[nwanted++])
			die("out of memory");
	}

	if (!access(path, F_OK))
		link = bpf_link__open(path);
	if (link) {
		ok = !bpf_link__update_program(link, prog);
		bpf_link__destroy(link);
		if (ok) {
			nexchanged++;
			pr_debug("%s: program replaced", path);
			return true;
		}
	}
	unlink(LINK_DIR "/new");
	switch (how) {
	case AT_CGROUP:
		link = bpf_program__attach_cgroup(prog, target);
		break;
	case AT_NETNS:
		link = bpf_program__attach_netns(prog, target);
		break;
	case AT_TCX:
		link = bpf_program__attach_tcx(prog, target, NULL);
		break;
	case AT_LSM:
		link = bpf_program__attach_lsm(prog);
		break;
	case AT_TRACE:
		link = bpf_program__attach_trace(prog);
		break;
	default:
		break;
	}
	ok = link && !bpf_link__pin(link, LINK_DIR "/new") &&
	     !rename(LINK_DIR "/new", path);
	if (!ok && how != AT_TCX)
		die("%s: %s", path, strerror(errno));
	err = errno;
	if (ok)
		pr_debug("%s: attached", path);
	else
		link_unpin(LINK_DIR "/new");
	bpf_link__destroy(link);
	errno = err;
	return ok;
}

void link_detach(const char *fmt, ...)
{
	char path[128] = LINK_DIR "/";
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(path + strlen(path), sizeof(path) - strlen(path), fmt, ap);
	va_end(ap);
	link_unpin(path);
}

void link_finish(void)
{
	DIR *dir = opendir(LINK_DIR);
	struct dirent *e;
	char path[300];
	int i;

	if (!dir)
		die(LINK_DIR ": %s", strerror(errno));
	while ((e = readdir(dir))) {
		for (i = 0; i < nwanted && strcmp(wanted[i], e->d_name); i++)
			;
		if (i == nwanted && e->d_name[0] != '.') {
			snprintf(path, sizeof(path), LINK_DIR "/%s", e->d_name);
			link_unpin(path);
			if (strcmp(e->d_name, "not_ready"))
				pr_info("%s: detached", path);
			else
				pr_info("startup finished, accepting outgoing connections");
		}
	}
	closedir(dir);
	pr_info("attached %d links, %d reused", nwanted, nexchanged);
	while (nwanted)
		free(wanted[--nwanted]);
}
