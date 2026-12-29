// SPDX-License-Identifier: GPL-2.0-or-later
/* See written.h. The directory is what is watched: another file in its place is
 * another inode.
 */
#include <stdalign.h>
#include <string.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include "written.h"
#include "lib/compiler.h"
#include "lib/container_of.h"

static void on_directory(struct watch *watch, uint32_t events)
{
	const struct written *w = container_of(watch, struct written, watch);
	char buf[4096] __aligned(alignof(struct inotify_event));
	const struct inotify_event *e;
	bool changed = false;
	ssize_t n, i;

	(void)events;
	while ((n = read(watch->fd, buf, sizeof(buf))) > 0)
		for (i = 0; i < n; i += sizeof(*e) + e->len) {
			e = (const void *)(buf + i);
			changed |= e->mask & IN_Q_OVERFLOW ||
				   (e->len && !strcmp(e->name, w->name));
		}
	if (changed)
		w->again();
}

bool written_watch(struct written *w, const char *directory)
{
	w->watch.ready = on_directory;
	w->watch.fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
	return w->watch.fd >= 0 &&
	       inotify_add_watch(w->watch.fd, directory,
				 IN_CLOSE_WRITE | IN_MOVED_TO) >= 0 &&
	       watch_set(&w->watch, EPOLLIN);
}
