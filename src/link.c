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

/* The links of this start, which are the ones to keep. */
static void want_pin(const char *path)
{
	if (nwanted == MAX_PINS)
		die("%s: too many links", path);
	wanted[nwanted] = strdup(strrchr(path, '/') + 1);
	if (!wanted[nwanted++])
		die("out of memory");
}

/* Puts the program in the place of the one that a pinned link has. */
static bool exchange_program(struct bpf_program *prog, const char *path)
{
	struct bpf_link *link;
	bool ok;

	if (access(path, F_OK))
		return false;
	link = bpf_link__open(path);
	if (!link)
		return false;
	ok = !bpf_link__update_program(link, prog);
	bpf_link__destroy(link);
	if (!ok)
		return false;
	nexchanged++;
	pr_debug("%s: program replaced", path);
	return true;
}

static struct bpf_link *attach_program(struct bpf_program *prog, int how,
				       int target)
{
	switch (how) {
	case AT_CGROUP:
		return bpf_program__attach_cgroup(prog, target);
	case AT_NETNS:
		return bpf_program__attach_netns(prog, target);
	case AT_TCX:
		return bpf_program__attach_tcx(prog, target, NULL);
	case AT_LSM:
		return bpf_program__attach_lsm(prog);
	case AT_TRACE:
		return bpf_program__attach_trace(prog);
	default:
		return NULL;
	}
}

bool link_attach(struct bpf_program *prog, int how, int target, const char *fmt,
		 ...)
{
	char path[128] = LINK_DIR "/";
	struct bpf_link *link;
	va_list ap;
	bool ok;
	int err;

	va_start(ap, fmt);
	vsnprintf(path + strlen(path), sizeof(path) - strlen(path), fmt, ap);
	va_end(ap);
	if (starting)
		want_pin(path);
	if (exchange_program(prog, path))
		return true;
	unlink(LINK_DIR "/new");
	link = attach_program(prog, how, target);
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
