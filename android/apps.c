// SPDX-License-Identifier: GPL-2.0-or-later
/* UIDs of the packages, read from packages.list, which is written by
 * Settings.writePackageListLPr() of PackageManagerService. It is replaced
 * whenever a package is installed or removed, before the app can be started.
 */
#define pr_fmt(...) "apps: " __VA_ARGS__
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "apps.h"
#include "connections.h"
#include "map.h"
#include "no_network.h"
#include "publish.h"
#include "remove.h"
#include "settings.h"
#include "value.h"
#include "written.h"
#include "bpf/android.h"
#include "lib/log.h"

#ifndef PACKAGES_DIR
#define PACKAGES_DIR "/data/system"
#endif
#define PACKAGES "packages.list"

/* user is -1 for all users. uid is the app ID. */
struct entry {
	__u32 uid;
	bool all;
	__u64 bits;
};

static struct entry *known;
static size_t nknown;

/* Format of a line: NAME UID DEBUGGABLE DIRECTORY SELINUX GROUPS and more, see
 * Settings.java. The fields do not contain spaces.
 */
bool apps_listed(void (*each)(void *ctx, const char *name, __u32 uid,
			      const char *groups),
		 void *ctx)
{
	FILE *f = fopen(PACKAGES_DIR "/" PACKAGES, "re");
	char *line = NULL, name[256], groups[512];
	size_t size = 0;
	__u32 uid;

	if (!f)
		return false;
	while (getline(&line, &size, f) >= 0) {
		*groups = '\0';
		if (sscanf(line, "%255s %u %*s %*s %*s %511s", name, &uid,
			   groups) >= 2)
			each(ctx, name, uid % PER_USER, groups);
	}
	free(line);
	fclose(f);
	return true;
}

struct installed {
	void (*each)(void *ctx, const char *name, __u32 uid);
	void *ctx;
};

static void without_groups(void *ctx, const char *name, __u32 uid,
			   const char *groups)
{
	const struct installed *to = ctx;

	(void)groups;
	to->each(to->ctx, name, uid);
}

bool apps_installed(void (*each)(void *ctx, const char *name, __u32 uid),
		    void *ctx)
{
	struct installed to = { each, ctx };

	return apps_listed(without_groups, &to);
}

void apps_users(void (*each)(void *ctx, int user), void *ctx)
{
	struct dirent *e;
	DIR *users = opendir(USERS);

	each(ctx, 0);
	while (users && (e = readdir(users)))
		if (isdigit((unsigned char)e->d_name[0]) &&
		    strcmp(e->d_name, "0"))
			each(ctx, atoi(e->d_name));
	if (users)
		closedir(users);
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

/* apps of the lists, in addition to conf->apps */
static struct app_bits *listed;
static size_t nlisted;

static void add_listed(void *ctx, const struct app_bits *app)
{
	const struct app_set *set = ctx;

	if (conf->napps + conf->nuids + nlisted >= APPS_MAX) {
		pr_ratelimited(LOG_WARNING,
			       "more than %d, ignoring the last ones",
			       APPS_MAX);
		free(app->name);
		return;
	}
	if (!(nlisted & (nlisted - 1))) {
		listed = reallocarray(listed, nlisted ? 2 * nlisted : 1,
				      sizeof(*listed));
		if (!listed)
			die("out of memory");
	}
	listed[nlisted] = *app;
	listed[nlisted++].bits = set->bits;
}

/* Invalid lines are skipped, because the list is already in use. They are
 * reported as errors when a configuration is checked.
 */
bool apps_in(const struct app_set *set,
	     void (*each)(void *ctx, const struct app_bits *app), void *ctx)
{
	FILE *f = fopen(set->file, "re");
	char *line = NULL, *item;
	struct app_bits app;
	size_t size = 0;
	int n = 0;

	if (!f)
		return errno == ENOENT;
	while (getline(&line, &size, f) >= 0) {
		n++;
		line[strcspn(line, "#\n")] = '\0';
		item = line + strspn(line, " \t\r");
		item[strcspn(item, " \t\r")] = '\0';
		if (!*item)
			continue;
		if (parse_app(item, &app))
			each(ctx, &app);
		else
			pr_warn("%s:%d: %s: invalid package name, ignored",
				set->file, n, item);
	}
	free(line);
	fclose(f);
	return true;
}

/* If a list cannot be read, the previous one is kept. */
static bool read_lists(void)
{
	struct app_bits *was = listed;
	size_t nwas = nlisted, i;
	const struct app_set *set;
	bool ok = true;

	listed = NULL;
	nlisted = 0;
	for (set = conf->app_sets; ok && set < conf->app_sets + conf->napp_sets;
	     set++) {
		ok = apps_in(set, add_listed, (void *)set);
		if (!ok)
			pr_warn("%s: %s", set->file, strerror(errno));
	}
	if (!ok) {
		for (i = 0; i < nlisted; i++)
			free(listed[i].name);
		free(listed);
		listed = was;
		nlisted = nwas;
		return false;
	}
	for (i = 0; i < nwas; i++)
		free(was[i].name);
	free(was);
	return true;
}

static const struct app_bits *app_at(size_t i)
{
	return i < conf->napps ? &conf->apps[i] : &listed[i - conf->napps];
}

static void add_package(void *ctx, const char *name, __u32 uid)
{
	const struct app_bits *a;
	size_t i;

	for (i = 0; i < conf->napps + nlisted; i++) {
		a = app_at(i);
		if (!strcmp(a->name, name))
			add(ctx, a->user < 0 ? uid : a->user * PER_USER + uid,
			    a->user < 0, a->bits);
	}
}

static struct bpf_map *map_of(const struct entry *e)
{
	return e->all ? skel->maps.apps : skel->maps.by_uid;
}

static __u64 bits_in(const struct entry *e, size_t n, const struct entry *of)
{
	for (; n; e++, n--)
		if (e->uid == of->uid && e->all == of->all)
			return e->bits;
	return 0;
}

static void read_packages(void)
{
	struct changed_app *changed;
	struct table now = {};
	size_t i, n = 0;

	/* keep the entries of uid() */
	for (i = 0; i < conf->nuids; i++)
		add(&now, conf->uids[i].id, false, conf->uids[i].bits);
	if (conf->private_dns && settings_private_dns_automatic())
		add(&now, UID_DNS, false, conf->private_dns);
	if (conf->napps + nlisted && !apps_installed(add_package, &now)) {
		pr_ratelimited(LOG_WARNING,
			       PACKAGES_DIR "/" PACKAGES
					    ": %s, app() stays as it is",
			       strerror(errno));
		free(now.e);
		return;
	}
	changed = calloc(now.n + nknown + 1, sizeof(*changed));
	if (!changed)
		die("out of memory");
	for (i = 0; i < now.n; i++) {
		if (bits_in(known, nknown, &now.e[i]) == now.e[i].bits)
			continue;
		map_set(map_of(&now.e[i]), &now.e[i].uid, &now.e[i].bits);
		changed[n++] =
			(struct changed_app){ now.e[i].uid, now.e[i].all };
	}
	for (i = 0; i < nknown; i++) {
		if (bits_in(now.e, now.n, &known[i]))
			continue;
		unpublish(bpf_map__fd(map_of(&known[i])), &known[i].uid);
		changed[n++] =
			(struct changed_app){ known[i].uid, known[i].all };
	}
	free(known);
	known = now.e;
	nknown = now.n;
	pr_debug("%zu UIDs, %zu changed", nknown, n);
	connections_apps_changed(changed, n);
	free(changed);
}

bool apps_changed(void)
{
	if (!read_lists())
		return false;
	read_packages();
	no_network_update();
	pr_info("lists reloaded, %zu apps", nlisted);
	return true;
}

void apps_again(void)
{
	read_packages();
}

static void on_packages(void)
{
	read_packages();
	no_network_update();
	remove_look();
}

void apps_start(void)
{
	static struct written packages = { .name = PACKAGES,
					   .again = on_packages };

	if (!read_lists())
		die("failed to read the lists of apps");
	if (!written_watch(&packages, PACKAGES_DIR))
		die("inotify: " PACKAGES_DIR ": %s", strerror(errno));
	on_packages();
}

/* All packages with the same UID. */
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

/* Whether a package is also listed in all conditions that contain another one.
 */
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
		/* apps of system(essential) do not have to be installed */
		if (b < a || a->bits == c->essential)
			continue;
		s = (struct sharing){ .name = a->name, .conf = c, .app = a };
		if (!apps_installed(find_number, &s)) {
			pr_warn(PACKAGES_DIR "/" PACKAGES ": %s",
				strerror(errno));
			return;
		}
		if (!s.found) {
			pr_warn("app(%s): not installed", a->name);
			continue;
		}
		apps_installed(find_others, &s);
		if (*s.others)
			pr_warn("app(%s): has the same UID as %s, the rule applies to them as well",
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
	struct passwd *system = s.uid < 10000 ? getpwuid(s.uid) : NULL;

	if (s.uid >= 10000)
		apps_installed(find_name, &s);
	else if (system)
		snprintf(s.others, sizeof(s.others), "%s", system->pw_name);
	if (!*s.others)
		snprintf(text, sizeof(text), "uid %u", uid);
	else if (uid < PER_USER)
		snprintf(text, sizeof(text), "%s", s.others);
	else
		snprintf(text, sizeof(text), "%.200s@%u", s.others,
			 uid / PER_USER);
	return text;
}
