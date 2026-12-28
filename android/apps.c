// SPDX-License-Identifier: GPL-2.0-or-later
/* The packages and their numbers, as Android's package manager writes them to
 * packages.list: PackageManagerService, Settings.writePackageListLPr(). It puts
 * another file in the place of the old one whenever something is installed or
 * removed, before the app can run.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "apps: " __VA_ARGS__
#include <errno.h>
#include <stdalign.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/inotify.h>
#include "apps.h"
#include "map.h"
#include "publish.h"
#include "bpf/android.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/loop.h"

#ifndef PACKAGES_DIR
#define PACKAGES_DIR "/data/system"
#endif
#define PACKAGES "packages.list"

/* A user is none if it is -1. The number is without the user's. */
struct entry {
	__u32 uid;
	bool all;
	__u64 bits;
};

static struct entry *known;
static size_t nknown;

/* Each package with its number; false if the list cannot be read. */
static bool each_package(void (*each)(void *ctx, const char *name, __u32 uid),
			 void *ctx)
{
	FILE *f = fopen(PACKAGES_DIR "/" PACKAGES, "re");
	char *line = NULL, name[256];
	size_t size = 0;
	__u32 uid;

	if (!f)
		return false;
	while (getline(&line, &size, f) >= 0)
		if (sscanf(line, "%255s %u", name, &uid) == 2)
			each(ctx, name, uid % PER_USER);
	free(line);
	fclose(f);
	return true;
}

struct table {
	struct entry *e;
	size_t n;
};

static void add(struct table *t, __u32 uid, bool all, __u64 bits)
{
	size_t i;

	for (i = 0; i < t->n; i++)
		if (t->e[i].uid == uid && t->e[i].all == all) {
			t->e[i].bits |= bits;
			return;
		}
	t->e = reallocarray(t->e, t->n + 1, sizeof(*t->e));
	if (!t->e)
		die("out of memory");
	t->e[t->n++] = (struct entry){ uid, all, bits };
}

static void add_package(void *ctx, const char *name, __u32 uid)
{
	const struct app_bits *a;

	for (a = conf->apps; a < conf->apps + conf->napps; a++)
		if (!strcmp(a->name, name))
			add(ctx, a->user < 0 ? uid : a->user * PER_USER + uid,
			    a->user < 0, a->bits);
}

static struct bpf_map *map_of(const struct entry *e)
{
	return e->all ? skel->maps.apps : skel->maps.by_uid;
}

static void read_packages(void)
{
	struct table now = {};
	size_t i, j;

	/* those that the configuration names by their number stay */
	for (i = 0; i < conf->nuids; i++)
		add(&now, conf->uids[i].id, false, conf->uids[i].bits);
	if (conf->napps && !each_package(add_package, &now)) {
		pr_ratelimited(LOG_WARNING,
			       PACKAGES_DIR "/" PACKAGES
					    ": %s, app() stays as it is",
			       strerror(errno));
		free(now.e);
		return;
	}
	for (i = 0; i < now.n; i++)
		map_set(map_of(&now.e[i]), &now.e[i].uid, &now.e[i].bits);
	for (i = 0; i < nknown; i++) {
		for (j = 0; j < now.n; j++)
			if (now.e[j].uid == known[i].uid &&
			    now.e[j].all == known[i].all)
				break;
		if (j == now.n)
			unpublish(bpf_map__fd(map_of(&known[i])),
				  &known[i].uid);
	}
	free(known);
	known = now.e;
	nknown = now.n;
	pr_debug("%zu numbers in the tables", nknown);
}

static void on_packages(struct watch *w, uint32_t events)
{
	char buf[4096] __aligned(alignof(struct inotify_event));
	const struct inotify_event *e;
	bool changed = false;
	ssize_t n, i;

	(void)events;
	while ((n = read(w->fd, buf, sizeof(buf))) > 0)
		for (i = 0; i < n; i += sizeof(*e) + e->len) {
			e = (const void *)(buf + i);
			changed |= e->mask & IN_Q_OVERFLOW ||
				   (e->len && !strcmp(e->name, PACKAGES));
		}
	if (changed)
		read_packages();
}

void apps_start(void)
{
	static struct watch packages = { .fd = -1, .ready = on_packages };

	if (conf->napps) {
		packages.fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
		if (packages.fd < 0 ||
		    inotify_add_watch(packages.fd, PACKAGES_DIR,
				      IN_CLOSE_WRITE | IN_MOVED_TO) < 0 ||
		    !watch_set(&packages, EPOLLIN))
			die("inotify: " PACKAGES_DIR ": %s", strerror(errno));
	}
	read_packages();
}

/* The packages that have the number of one, among all. */
struct sharing {
	const char *name;
	const struct conf *conf;
	const struct app_bits *app;
	__u32 uid;
	bool found;
	char others[512];
};

static void find_number(void *ctx, const char *name, __u32 uid)
{
	struct sharing *s = ctx;

	if (strcmp(name, s->name))
		return;
	s->uid = uid;
	s->found = true;
}

/* Whether a package is named wherever another one is. */
static bool named_too(const struct conf *c, const struct app_bits *app,
		      const char *name)
{
	const struct app_bits *a;

	for (a = c->apps; a < c->apps + c->napps; a++)
		if (!strcmp(a->name, name) && a->user == app->user &&
		    !(app->bits & ~a->bits))
			return true;
	return false;
}

static void find_others(void *ctx, const char *name, __u32 uid)
{
	struct sharing *s = ctx;
	size_t len = strlen(s->others);

	if (uid != s->uid || !strcmp(name, s->name) ||
	    named_too(s->conf, s->app, name))
		return;
	snprintf(s->others + len, sizeof(s->others) - len, "%s%s",
		 len ? ", " : "", name);
}

void apps_check(const struct conf *c)
{
	const struct app_bits *a, *b;
	struct sharing s;

	for (a = c->apps; a < c->apps + c->napps; a++) {
		for (b = c->apps; b < a && strcmp(b->name, a->name); b++)
			;
		if (b < a)
			continue;
		s = (struct sharing){ .name = a->name, .conf = c, .app = a };
		if (!each_package(find_number, &s)) {
			pr_warn(PACKAGES_DIR "/" PACKAGES ": %s",
				strerror(errno));
			return;
		}
		if (!s.found) {
			pr_warn("app(%s): not installed", a->name);
			continue;
		}
		each_package(find_others, &s);
		if (*s.others)
			pr_warn("app(%s): has the same number as %s, which the rule means as well",
				a->name, s.others);
	}
}

static void find_name(void *ctx, const char *name, __u32 uid)
{
	struct sharing *s = ctx;

	if (uid == s->uid && !*s->others)
		snprintf(s->others, sizeof(s->others), "%s", name);
}

const char *app_name(__u32 uid)
{
	static char text[300];
	struct sharing s = { .uid = uid % PER_USER };

	if (s.uid >= 10000)
		each_package(find_name, &s);
	if (!*s.others)
		snprintf(text, sizeof(text), "uid %u", uid);
	else if (uid < PER_USER)
		snprintf(text, sizeof(text), "%s", s.others);
	else
		snprintf(text, sizeof(text), "%.200s@%u", s.others,
			 uid / PER_USER);
	return text;
}
