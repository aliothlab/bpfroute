// SPDX-License-Identifier: GPL-2.0-or-later
/* Iterators over existing sockets, see sockets.h. */
#define pr_fmt(...) "load: " __VA_ARGS__
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include "conntrack.h"
#include "map.h"
#include "sockets.h"
#include "sweep.h"
#include "lib/log.h"
#include "lib/loop.h"

static struct ring_buffer *wakeups;
static struct bpf_link *udp_iter;

static bool run_iter(struct bpf_link *iter)
{
	int fd = iter ? bpf_iter_create(bpf_link__fd(iter)) : -1;
	char buf[64];

	if (fd < 0) {
		pr_ratelimited(LOG_WARNING,
			       "failed to iterate over sockets: %s",
			       strerror(errno));
		return false;
	}
	while (read(fd, buf, sizeof(buf)) > 0)
		;
	close(fd);
	return true;
}

/* Run an iterator over all sockets, or over those in map. */
static bool run_once(struct bpf_program *prog, struct bpf_map *map)
{
	LIBBPF_OPTS(bpf_iter_attach_opts, opts);
	union bpf_iter_link_info info = {};
	struct bpf_link *iter;
	bool ran;

	if (map) {
		info.map.map_fd = bpf_map__fd(map);
		opts.link_info = &info;
		opts.link_info_len = sizeof(info);
	}
	iter = bpf_program__attach_iter(prog, &opts);
	ran = run_iter(iter);
	bpf_link__destroy(iter);
	return ran;
}

static int on_wakeup(void *ctx, void *data, size_t size)
{
	(void)ctx;
	(void)data;
	(void)size;
	return 0;
}

static int on_moved(void *ctx, void *data, size_t size)
{
	(void)ctx;
	(void)size;
	conntrack_forget(data);
	return 0;
}

static void on_wakeups(struct watch *w, uint32_t events)
{
	__u32 wanted;

	(void)w;
	(void)events;
	ring_buffer__consume(wakeups);
	/* after the ring buffer has been drained, see wake() */
	wanted = __atomic_exchange_n(&skel->bss->wanted, 0, __ATOMIC_SEQ_CST);
	if (wanted & WAKE_BIND)
		run_iter(udp_iter);
	if (wanted & WAKE_FULL)
		sweep(true);
}

bool sockets_tell_listeners(void)
{
	return run_once(skel->progs.listeners, skel->maps.sock_info);
}

void sockets_find(void)
{
	if (!udp_iter)
		udp_iter =
			bpf_program__attach_iter(skel->progs.udp_sockets, NULL);
	if (!run_once(skel->progs.socket_files, NULL) ||
	    !run_once(skel->progs.socket_owners, skel->maps.found) ||
	    !run_iter(udp_iter) || !run_once(skel->progs.tcp_sockets, NULL) ||
	    !sockets_tell_listeners())
		die("failed to iterate over sockets: %s", strerror(errno));
}

void sockets_watch(void)
{
	static struct watch woken = { .fd = -1, .ready = on_wakeups };

	wakeups = ring_buffer__new(bpf_map__fd(skel->maps.wakeups), on_wakeup,
				   NULL, NULL);
	if (!wakeups ||
	    ring_buffer__add(wakeups, bpf_map__fd(skel->maps.moved_flows),
			     on_moved, NULL))
		die("ring buffer: %s", strerror(errno));
	woken.fd = ring_buffer__epoll_fd(wakeups);
	if (!watch_set(&woken, EPOLLIN))
		die("ring buffer: %s", strerror(errno));
}

void sockets_release(void)
{
	ring_buffer__free(wakeups);
	bpf_link__destroy(udp_iter);
}
