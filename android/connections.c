// SPDX-License-Identifier: GPL-2.0-or-later
/* Programs of the kernel's go through all sockets here, one after the other. Which
 * connection stays and which one ends they decide by the same rules as anything
 * else: see settle() in bpf/android.bpf.c.
 */
#define pr_fmt(...) "connections: " __VA_ARGS__
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include "conf.h"
#include "connections.h"
#include "map.h"
#include "pin.h"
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

/* Reading is what makes the program run. */
static bool go_through(int prog)
{
	int link = bpf_link_create(prog, 0, BPF_TRACE_ITER, NULL);
	int iter = link < 0 ? -1 : bpf_iter_create(link);
	bool ok = iter >= 0;
	char none[64];
	ssize_t n;

	while (ok && (n = read(iter, none, sizeof(none))))
		ok = n > 0 || errno == EAGAIN || errno == EINTR;
	if (iter >= 0)
		close(iter);
	if (link >= 0)
		close(link);
	return ok;
}

void connections_settle(void)
{
	if (!started)
		return;
	memset(skel->bss->listening, 0, sizeof(skel->bss->listening));
	if (!go_through(bpf_program__fd(skel->progs.settle)))
		pr_warn("failed to end the ones from before: %s",
			strerror(errno));
	skel->bss->settled = 1;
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
		pr_warn("client does not listen: %u of %u sockets found",
			skel->bss->registered, wanted());
}

void connections_client(void)
{
	tries = 0;
	timer_set(&looks, &next);
}

void connections_end_proxied(void)
{
	int prog = bpf_obj_get(PIN_DIR "/end_proxied");

	if (prog >= 0 && !go_through(prog))
		pr_warn("failed to end those through a proxy: %s",
			strerror(errno));
	if (prog >= 0)
		close(prog);
}
