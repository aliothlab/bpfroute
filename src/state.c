// SPDX-License-Identifier: GPL-2.0-or-later
/* State that outlives the daemon: the pinned objects, and a file that describes
 * the other changes to the system.
 *
 * Under systemd, the pins are in a private bpffs that is only kept alive by its
 * file descriptors. The daemon holds one, and systemd keeps a copy in the file
 * descriptor store of the service. It is passed to the next daemon and closed
 * when the service is stopped, even if no daemon is running. The commands
 * access the pins through the descriptor of the daemon, using a symbolic link.
 *
 * Without systemd, the shared bpffs is used, and the pins are removed when the
 * daemon is interrupted.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "load: " __VA_ARGS__
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <systemd/sd-daemon.h>
#include "pin.h"
#include "state.h"
#include "units.h"
#include "lib/log.h"
#include "lib/strscpy.h"

#define STATE RUN_DIR "/state"
#define NEW RUN_DIR "/new"
#define PINS "bpfroute"
#define FD_NAME "bpf"

/* root of the bpffs used for pins */
static int pins = -1;

struct state state_read(void)
{
	int fd = open(STATE, O_RDONLY | O_CLOEXEC);
	struct state s = {};
	struct stat st;

	if (fd < 0)
		return s;
	if (fstat(fd, &st) ||
	    (st.st_size != sizeof(s) &&
	     st.st_size != offsetof(struct state, exits)) ||
	    read(fd, &s, sizeof(s)) != st.st_size)
		s = (struct state){};
	close(fd);
	return s;
}

void state_write(const struct state *s)
{
	int fd = open(NEW, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);

	if (fd < 0 || write(fd, s, sizeof(*s)) != sizeof(*s) || close(fd) ||
	    rename(NEW, STATE))
		die(STATE ": %s", strerror(errno));
}

bool state_holds(const struct state *s)
{
	return s->abi == ABI && !access(PIN_DIR "/records", F_OK);
}

/* bpffs used for pins, from the file descriptor store if there is one */
static int find_pins(void)
{
	char **names = NULL;
	int i, fd = -1, n = sd_listen_fds_with_names(1, &names);

	for (i = 0; i < n; i++) {
		if (fd < 0 && !strcmp(names[i], FD_NAME))
			fd = SD_LISTEN_FDS_START + i;
		free(names[i]);
	}
	free(names);
	if (fd >= 0)
		return fd;
	fd = open("/sys/fs/bpf", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		die("/sys/fs/bpf: %s", strerror(errno));
	i = sd_pid_notify_with_fds(
		0, 0, "FDSTORE=1\nFDNAME=" FD_NAME "\nFDPOLL=0", &fd, 1);
	if (i < 0)
		die("failed to hand /sys/fs/bpf to systemd: %s", strerror(-i));
	return fd;
}

void state_open(void)
{
	char path[64];
	int dir;

	if (mkdir(RUN_DIR, 0755) && errno != EEXIST)
		die(RUN_DIR ": %s", strerror(errno));
	dir = open(RUN_DIR, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dir < 0 || flock(dir, LOCK_EX | LOCK_NB))
		die(RUN_DIR ": %s", dir < 0 ? strerror(errno) : "in use");
	pins = find_pins();
	if (mkdirat(pins, PINS, 0700) && errno != EEXIST)
		die("/sys/fs/bpf/" PINS ": %s", strerror(errno));
	snprintf(path, sizeof(path), "/proc/%d/fd/%d/" PINS, getpid(), pins);
	unlink(NEW);
	if (symlink(path, NEW) || rename(NEW, PIN_DIR))
		die(PIN_DIR ": %s", strerror(errno));
}

void state_remove(void)
{
	unlinkat(pins, PINS, AT_REMOVEDIR);
	unlink(PIN_DIR);
	unlink(STATE);
}

static bool cgroup_populated(const char *cgroup)
{
	char path[PATH_MAX + 32], line[64];
	bool is = false;
	FILE *f;

	snprintf(path, sizeof(path), "%s/cgroup.events", cgroup);
	f = fopen(path, "re");
	while (f && fgets(line, sizeof(line), f))
		is |= !strcmp(line, "populated 1\n");
	if (f)
		fclose(f);
	return is;
}

/* Whether there are processes in any cgroup below this one, except on the path
 * to own, which is relative to it.
 */
static bool others_in(char *cgroup, const char *own)
{
	size_t len = strlen(cgroup), first = strcspn(own, "/");
	DIR *dir = opendir(cgroup);
	bool found = false;
	struct dirent *e;

	while (dir && !found && (e = readdir(dir))) {
		if (e->d_type != DT_DIR || e->d_name[0] == '.' ||
		    len + strlen(e->d_name) + 2 > PATH_MAX ||
		    (len == strlen(CGROUP) && !strcmp(e->d_name, "init.scope")))
			continue;
		snprintf(cgroup + len, PATH_MAX - len, "/%s", e->d_name);
		if (strlen(e->d_name) == first &&
		    !strncmp(e->d_name, own, first))
			found = own[first] &&
				others_in(cgroup, own + first + 1);
		else
			found = cgroup_populated(cgroup);
		cgroup[len] = '\0';
	}
	if (dir)
		closedir(dir);
	return found;
}

void state_outlast(void)
{
	char cgroup[PATH_MAX], own[PATH_MAX] = "";
	FILE *f;

	if (sd_notify(0, "STOPPING=1") != -ECONNREFUSED)
		return;
	f = fopen("/proc/self/cgroup", "re");
	if (!f)
		return;
	if (!fgets(own, sizeof(own), f))
		own[0] = '\0';
	fclose(f);
	if (strncmp(own, "0::/", 4))
		return;
	*strchrnul(own, '\n') = '\0';
	for (;;) {
		strscpy(cgroup, CGROUP, sizeof(cgroup));
		if (!others_in(cgroup, own + 4))
			return;
		usleep(20000);
	}
}
