// SPDX-License-Identifier: GPL-2.0-or-later
/* See troubles.h. TCP connections without a response are recorded by
 * look_at_app() in bpf/android.bpf.c when they are closed or while the state is
 * displayed. For QUIC, the kernel cannot detect the end of a connection. Its
 * state is stored in the flow and evaluated here, using the same rules.
 */
#define pr_fmt(...) "troubles: " __VA_ARGS__
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include "app.h"
#include "entry.h"
#include "load.h"
#include "map.h"
#include "pin.h"
#include "troubles.h"
#include "bpf/android.h"
#include "lib/compiler.h"
#include "lib/log.h"

/* State of an app. */
struct app {
	__u32 uid;
	__u32 heard; /* time of the last response in ticks, 0 if none */
	struct trouble tcp;
	struct trouble quic;
};

struct apps {
	struct app all[TROUBLES_MAX];
	size_t n;
	__u32 now;
	/* Time of the last response from the server in ticks. If the server
	 * does not respond over TCP, no apps are reported. If it does not
	 * support UDP, QUIC is ignored.
	 */
	__u32 server_tcp;
	__u32 server_quic;
};

static struct app *app_of(struct apps *apps, __u32 uid)
{
	struct app *a;

	for (a = apps->all; a < apps->all + apps->n; a++)
		if (a->uid == uid)
			return a;
	if (apps->n == TROUBLES_MAX)
		return NULL;
	*a = (struct app){ .uid = uid };
	apps->n++;
	return a;
}

static void add_tcp(void *ctx, const void *key, const void *value)
{
	struct app *a = app_of(ctx, *(const __u32 *)key);

	if (a)
		a->tcp = *(const struct trouble *)value;
}

static void add_heard(void *ctx, const void *key, const void *value)
{
	struct app *a = app_of(ctx, *(const __u32 *)key);

	if (a)
		a->heard = *(const __u32 *)value;
}

static __u32 max(__u32 a, __u32 b)
{
	return a > b ? a : b;
}

/* Same as count_trouble(). Called after the responses of all flows have been
 * collected, in no particular order. Only the last connection can still be
 * undecided.
 */
static void add_quic(void *ctx, const void *key, const void *value)
{
	const __u32 needs = CHOICE_IS_QUIC | CHOICE_IS_AGAIN;
	const struct flow_choice *f = value;
	const struct flow_key *k = key;
	const __u32 at = f->began * TICKS;
	bool counts = f->is & CHOICE_IS_COUNTED;
	struct apps *apps = ctx;
	struct trouble *t;
	struct app *a;

	if ((f->is & needs) != needs || f->heard ||
	    apps->now - f->began < TROUBLE_WITHIN / TICKS)
		return;
	a = app_of(apps, f->for_uid ? f->for_uid : f->uid);
	if (!a || a->heard >= at)
		return;
	t = &a->quic;
	t->several |= t->last && memcmp(&t->to, &k->daddr, sizeof(t->to));
	t->count += counts;
	if (counts && (!t->began || at < t->began))
		t->began = at;
	if (at >= t->last) {
		t->last = at;
		t->open = !counts;
		t->to = k->daddr;
	}
}

/* Count the last connection if the server has responded in the meantime. */
static void settle(struct trouble *t, __u32 server)
{
	if (t->open && server > t->last) {
		t->count++;
		if (!t->began)
			t->began = t->last;
	}
	t->open = 0;
}

struct said {
	__u32 uid;
	__u32 since;
	__u32 count;
	struct ip to;
};

struct list {
	struct said all[TROUBLES_MAX];
	size_t n;
};

/* The app may have been uninstalled, so failed lookups are stored as well. */
static void add_said(struct list *l, struct app *a, const struct apps *apps)
{
	struct trouble *tcp = &a->tcp, *quic = &a->quic;
	const struct trouble *last = tcp->last > quic->last ? tcp : quic;
	bool several;
	__u32 since;

	settle(tcp, apps->server_tcp);
	settle(quic, max(apps->server_tcp, apps->server_quic));
	several = tcp->several || quic->several ||
		  (tcp->last && quic->last &&
		   memcmp(&tcp->to, &quic->to, sizeof(tcp->to)));
	if (tcp->count + quic->count < TROUBLES || !several)
		return;
	since = tcp->count ? tcp->began : quic->began;
	if (quic->count && quic->began < since)
		since = quic->began;
	l->all[l->n++] = (struct said){
		.uid = a->uid,
		.since = since,
		.count = tcp->count + quic->count,
		.to = last->to,
	};
}

static int by_uid(const void *a, const void *b)
{
	const struct said *x = a, *y = b;

	return x->uid < y->uid ? -1 : x->uid > y->uid;
}

typedef void (*each_fn)(void *ctx, const void *key, const void *value);

static void read_apps(int fd, size_t size, each_fn each, struct apps *apps)
{
	if (fd >= 0 && !entries_each(fd, sizeof(__u32), size, each, apps))
		pr_ratelimited(LOG_WARNING, "%s", strerror(errno));
}

static void read_flows(int fd, struct apps *apps)
{
	if (fd >= 0 &&
	    !entries_each(fd, sizeof(struct flow_key),
			  sizeof(struct flow_choice), add_quic, apps))
		pr_ratelimited(LOG_WARNING, "map flows: %s", strerror(errno));
}

static void look(struct list *l)
{
	static struct apps apps;
	int tcp = bpf_obj_get(CONFIG_DIR "/troubles");
	int heard = bpf_obj_get(CONFIG_DIR "/heard");
	int flows = bpf_obj_get(CONFIG_DIR "/flows");
	int health = bpf_obj_get(CONFIG_DIR "/health");
	const int fds[] = { tcp, heard, flows, health };
	struct server_health h = {};
	size_t i;

	apps.n = 0;
	apps.now = since_start();
	bpf_map_lookup_elem(health, &(__u32){ 0 }, &h);
	apps.server_tcp = h.answered;
	apps.server_quic = h.answered_quic;
	read_apps(tcp, sizeof(struct trouble), add_tcp, &apps);
	read_apps(heard, sizeof(__u32), add_heard, &apps);
	read_flows(flows, &apps);
	for (i = 0; i < ARRAY_SIZE(fds); i++)
		if (fds[i] >= 0)
			close(fds[i]);
	for (i = 0; i < apps.n; i++)
		add_said(l, &apps.all[i], &apps);
	qsort(l->all, l->n, sizeof(l->all[0]), by_uid);
}

void troubles_show(bool running)
{
	static struct list was, now;
	static bool shown;
	struct record_maps names;
	size_t i;

	now.n = 0;
	if (running)
		look(&now);
	if (shown && now.n == was.n &&
	    !memcmp(now.all, was.all, now.n * sizeof(now.all[0])))
		return;
	names = app_names_open();
	fputs("{\"t\":\"troubles\",\"apps\":[", stdout);
	for (i = 0; i < now.n; i++) {
		printf("%s{\"uid\":%u,\"since\":%lld,\"count\":%u,\"name\":",
		       i ? "," : "", now.all[i].uid,
		       app_clock(now.all[i].since / TICKS), now.all[i].count);
		app_name_of(&names, now.all[i].uid, &now.all[i].to);
		putchar('}');
	}
	puts("]}");
	app_names_close(&names);
	was = now;
	shown = true;
}

void troubles_forget(const struct changed_app *apps, size_t n)
{
	static struct apps there;
	int fd = bpf_map__fd(skel->maps.troubles);
	struct app *a;
	size_t i;

	there.n = 0;
	read_apps(fd, sizeof(struct trouble), add_tcp, &there);
	for (a = there.all; a < there.all + there.n; a++)
		for (i = 0; i < n; i++)
			if (apps[i].uid ==
			    (apps[i].all ? a->uid % PER_USER : a->uid))
				bpf_map_delete_elem(fd, &a->uid);
}
