// SPDX-License-Identifier: GPL-2.0-or-later
/* Runs the iterators that process all sockets. They evaluate the same rules as
 * the other programs to decide which connections must be closed, see settle()
 * in bpf/android.bpf.c. The connections are closed here.
 */
#define pr_fmt(...) "connections: " __VA_ARGS__
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netinet/in.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <bpf/bpf.h>
#include "conf.h"
#include "connections.h"
#include "entry.h"
#include "map.h"
#include "nl.h"
#include "troubles.h"
#include "bpf/android.h"
#include "lib/log.h"
#include "lib/loop.h"

#define EVERY_MS 50
#define TRIES 100

static void look(struct timer *t);
static struct timers looks = { .ms = EVERY_MS, .fire = look };
static struct timer next;
static unsigned int tries;
static bool started;

/* Reading the iterator runs the program. each is called with its output, a
 * sequence of cookies or requests. The buffer is a multiple of both sizes.
 */
static bool go_through_all(int prog,
			   void (*each)(void *ctx, const void *said, size_t n),
			   void *ctx)
{
	int link = bpf_link_create(prog, 0, BPF_TRACE_ITER, NULL);
	int iter = link < 0 ? -1 : bpf_iter_create(link);
	bool ok = iter >= 0;
	__u64 said[64 * sizeof(struct inet_diag_req_v2) / sizeof(__u64)];
	ssize_t n;

	while (ok && (n = read(iter, said, sizeof(said)))) {
		ok = n > 0 || errno == EAGAIN || errno == EINTR;
		if (n > 0 && each)
			each(ctx, said, n);
	}
	if (iter >= 0)
		close(iter);
	if (link >= 0)
		close(link);
	return ok;
}

static bool go_through(int prog)
{
	return go_through_all(prog, NULL, NULL);
}

struct doomed {
	struct inet_diag_req_v2 *list;
	size_t n;
};

static void to_end(void *ctx, const void *said, size_t n)
{
	const struct inet_diag_req_v2 *one = said;
	struct doomed *doomed = ctx;

	for (; n >= sizeof(*one); n -= sizeof(*one)) {
		if (!(doomed->n & (doomed->n - 1))) {
			doomed->list = reallocarray(
				doomed->list, doomed->n ? 2 * doomed->n : 1,
				sizeof(*doomed->list));
			if (!doomed->list)
				die("out of memory");
		}
		doomed->list[doomed->n++] = *one++;
	}
}

/* Close the connections returned by a program after it has completed. Closing
 * them earlier would modify the table while it is iterated, and sockets would
 * be skipped.
 */
static bool end_by(int prog)
{
	struct doomed doomed = {};
	bool ok = go_through_all(prog, to_end, &doomed);
	int err = errno, failed;
	struct {
		struct nlmsghdr h;
		struct inet_diag_req_v2 r;
	} req = {
		.h = { .nlmsg_len = sizeof(req), .nlmsg_type = SOCK_DESTROY },
	};
	size_t i;

	for (i = 0; i < doomed.n; i++) {
		req.r = doomed.list[i];
		failed = nl_request(NETLINK_SOCK_DIAG, &req.h);
		/* it may have been closed already */
		if (failed && failed != ENOENT) {
			ok = false;
			err = failed;
		}
	}
	free(doomed.list);
	errno = err;
	return ok;
}

/* tcp: iterator for TCP sockets. UDP is also processed if TCP fails. */
static bool end_with_udp(int tcp)
{
	bool ok = end_by(tcp);

	return end_by(bpf_program__fd(skel->progs.settle_udp)) && ok;
}

void connections_settle(void)
{
	if (!started)
		return;
	memset(skel->bss->listening, 0, sizeof(skel->bss->listening));
	if (!end_with_udp(bpf_program__fd(skel->progs.settle)))
		pr_warn("failed to close existing connections: %s",
			strerror(errno));
	skel->bss->settled = 1;
}

struct leaving {
	const struct changed_app *apps;
	size_t napps;
	struct flow_key *keys;
	size_t n;
};

static bool is_of(const struct changed_app *app, __u32 uid)
{
	return app->uid == (app->all ? uid % PER_USER : uid);
}

static void of_changed(void *ctx, const void *key, const void *value)
{
	const struct flow_key *k = key;
	const struct flow_choice *f = value;
	struct leaving *l = ctx;
	size_t i;

	if (k->proto != IPPROTO_UDP || f->out == OUT_RELAY)
		return;
	for (i = 0; i < l->napps; i++)
		if (is_of(&l->apps[i], f->uid) ||
		    is_of(&l->apps[i], f->for_uid))
			break;
	if (i == l->napps)
		return;
	if (!(l->n & (l->n - 1))) {
		l->keys = reallocarray(l->keys, l->n ? 2 * l->n : 1,
				       sizeof(*l->keys));
		if (!l->keys)
			die("out of memory");
	}
	l->keys[l->n++] = *k;
}

void connections_apps_changed(const struct changed_app *apps, size_t n)
{
	struct leaving l = { .apps = apps, .napps = n };
	int changed = bpf_map__fd(skel->maps.changed);
	int flows = bpf_map__fd(skel->maps.flows);
	const __u8 yes = 1;
	__u32 key;
	size_t i;

	if (!started || !n)
		return;
	for (i = 0; i < n; i++) {
		key = apps[i].all ? CHANGED_ALL(apps[i].uid) :
				    CHANGED_ONE(apps[i].uid);
		map_set(skel->maps.changed, &key, &yes);
	}
	if (!end_with_udp(bpf_program__fd(skel->progs.settle_apps)))
		pr_warn("failed to close connections of changed apps: %s",
			strerror(errno));
	for (i = 0; i < n; i++) {
		key = apps[i].all ? CHANGED_ALL(apps[i].uid) :
				    CHANGED_ONE(apps[i].uid);
		bpf_map_delete_elem(changed, &key);
	}
	/* without a recorded flow, the next datagram is routed again */
	if (!entries_each(flows, sizeof(struct flow_key),
			  sizeof(struct flow_choice), of_changed, &l))
		pr_warn("map flows: %s", strerror(errno));
	for (i = 0; i < l.n; i++)
		bpf_map_delete_elem(flows, &l.keys[i]);
	free(l.keys);
	troubles_forget(apps, n);
}

void connections_start(void)
{
	started = true;
	timers_add(&looks);
	connections_settle();
}

static unsigned int wanted(void)
{
	unsigned int n = 0;
	int i;

	for (i = 0; i < conf->nouts; i++)
		n += conf->outs[i].shadowsocks ? 2 : 0;
	return n;
}

static void look(struct timer *t)
{
	skel->bss->registered = 0;
	if (go_through(bpf_program__fd(skel->progs.client_tcp)) &&
	    go_through(bpf_program__fd(skel->progs.client_udp)) &&
	    skel->bss->registered >= wanted()) {
		pr_debug("client listens after %u ms", (tries + 1) * EVERY_MS);
		return;
	}
	if (++tries < TRIES)
		timer_set(&looks, t);
	else
		pr_warn("client is not listening: %u of %u sockets found",
			skel->bss->registered, wanted());
}

void connections_client(void)
{
	tries = 0;
	timer_set(&looks, &next);
}

static void go_through_pinned(const char *path,
			      void (*each)(void *ctx, const void *said,
					   size_t n),
			      void *ctx)
{
	int prog = bpf_obj_get(path);

	if (prog < 0)
		return;
	go_through_all(prog, each, ctx);
	close(prog);
}

void connections_end_proxied(void)
{
	int prog = bpf_obj_get(PIN_DIR "/end_proxied");

	if (prog < 0 && errno == ENOENT)
		return;
	if (prog < 0 || !end_by(prog))
		pr_warn("failed to close proxy connections: %s",
			strerror(errno));
	if (prog >= 0)
		close(prog);
}

void connections_ask_servers(void)
{
	go_through_pinned(PIN_DIR "/servers_now", NULL, NULL);
}

struct cookies {
	void (*each)(void *ctx, __u64 cookie);
	void *ctx;
};

/* Cookies are written one at a time, and the buffer size is a multiple of their
 * size, so reads never split them.
 */
static void each_cookie(void *ctx, const void *said, size_t n)
{
	const struct cookies *cookies = ctx;
	const __u64 *cookie = said;

	for (; n >= sizeof(*cookie); n -= sizeof(*cookie))
		cookies->each(cookies->ctx, *cookie++);
}

void connections_each_open(void (*each)(void *ctx, __u64 cookie), void *ctx)
{
	struct cookies cookies = { each, ctx };

	go_through_pinned(PIN_DIR "/open_now", each_cookie, &cookies);
}
