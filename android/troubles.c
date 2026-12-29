// SPDX-License-Identifier: GPL-2.0-or-later
/* See troubles.h. Whether a connection had no answer is seen by look_at_app()
 * of bpf/android.bpf.c when it ends, or while somebody asks for this.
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
#include "map.h"
#include "pin.h"
#include "troubles.h"
#include "bpf/android.h"
#include "lib/log.h"

struct one {
	__u32 uid;
	struct trouble t;
};

struct list {
	struct one all[TROUBLES_MAX];
	size_t n;
	struct server_health health;
};

static void add(void *ctx, const void *key, const void *value)
{
	struct list *l = ctx;

	if (l->n == TROUBLES_MAX)
		return;
	memset(&l->all[l->n], 0, sizeof(l->all[0]));
	memcpy(&l->all[l->n].uid, key, sizeof(__u32));
	memcpy(&l->all[l->n++].t, value, sizeof(struct trouble));
}

/* An app that asks for one name again and again may ask for one that is gone.
 */
static void add_said(void *ctx, const void *key, const void *value)
{
	struct trouble t = *(const struct trouble *)value;
	const struct list *l = ctx;

	t.count += trouble_counts(&t, &l->health);
	/* what changes without being told is not another state */
	t.open = 0;
	t.last = 0;
	if (t.count >= TROUBLES && t.several)
		add(ctx, key, &t);
}

static int by_uid(const void *a, const void *b)
{
	const struct one *x = a, *y = b;

	return x->uid < y->uid ? -1 : x->uid > y->uid;
}

static void read_all(int fd, struct list *l,
		     void (*each)(void *ctx, const void *key,
				  const void *value))
{
	l->n = 0;
	if (fd >= 0 &&
	    !entries_each(fd, sizeof(__u32), sizeof(struct trouble), each, l))
		pr_ratelimited(LOG_WARNING, "%s", strerror(errno));
}

void troubles_show(bool running)
{
	static struct list was, now;
	static bool shown;
	int fd = running ? bpf_obj_get(CONFIG_DIR "/troubles") : -1;
	int health = running ? bpf_obj_get(CONFIG_DIR "/health") : -1;
	__u32 zero = 0;
	struct record_maps names;
	size_t i;

	now.health = (struct server_health){};
	if (health >= 0) {
		bpf_map_lookup_elem(health, &zero, &now.health);
		close(health);
	}
	read_all(fd, &now, add_said);
	if (fd >= 0)
		close(fd);
	qsort(now.all, now.n, sizeof(now.all[0]), by_uid);
	if (shown && now.n == was.n &&
	    !memcmp(now.all, was.all, now.n * sizeof(now.all[0])))
		return;
	names = app_names_open();
	fputs("{\"t\":\"troubles\",\"apps\":[", stdout);
	for (i = 0; i < now.n; i++) {
		printf("%s{\"uid\":%u,\"since\":%lld,\"count\":%u,\"name\":",
		       i ? "," : "", now.all[i].uid,
		       app_clock(now.all[i].t.began / TICKS),
		       now.all[i].t.count);
		app_name_of(&names, now.all[i].uid, &now.all[i].t.to);
		putchar('}');
	}
	puts("]}");
	app_names_close(&names);
	was = now;
	shown = true;
}

void troubles_forget(const struct changed_app *apps, size_t n)
{
	static struct list l;
	int fd = bpf_map__fd(skel->maps.troubles);
	size_t i, j;

	read_all(fd, &l, add);
	for (i = 0; i < l.n; i++)
		for (j = 0; j < n; j++)
			if (apps[j].uid == (apps[j].all ?
						    l.all[i].uid % PER_USER :
						    l.all[i].uid))
				bpf_map_delete_elem(fd, &l.all[i].uid);
}
