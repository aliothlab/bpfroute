// SPDX-License-Identifier: GPL-2.0-or-later
/* The sets of apps of the configuration are files, and these are the two commands
 * that show and replace them. What is written is a line for each thing, with tabs
 * between; what is read is a line for each app, SET PACKAGE[@USER], and "end": half a
 * list, of a program that has ended, must not be taken for a whole one.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "apps: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/file.h>
#include "apps.h"
#include "control.h"
#include "lists.h"
#include "value.h"
#include "bpf/android.h"
#include "lib/log.h"

static void show_app(void *ctx, const struct app_bits *app)
{
	const struct app_set *set = ctx;

	if (app->user < 0)
		printf("app\t%s\t%s\n", set->name, app->name);
	else
		printf("app\t%s\t%s@%d\n", set->name, app->name, app->user);
	free(app->name);
}

static const char *target_name(const struct conf *c, __u8 out)
{
	return out == OUT_REJECT   ? "reject" :
	       out == OUT_LAN_ONLY ? "lan-only" :
				     c->outs[out].name;
}

void lists_show(const struct conf *c)
{
	const struct app_set *set;
	int i;

	for (set = c->app_sets; set < c->app_sets + c->napp_sets; set++) {
		printf("set\t%s\t%s\n", set->name, set->file);
		for (i = 0; i < c->nroutes; i++)
			if (c->routes[i].match & set->bits)
				printf("rule\t%s\t%s\t%s\n", set->name,
				       target_name(c, c->routes[i].out),
				       c->route_text[i]);
		if (!apps_in(set, show_app, (void *)set))
			die("%s: %s", set->file, strerror(errno));
	}
}

struct text {
	char *s;
	size_t len;
};

static bool has(const struct text *t, const char *line)
{
	size_t len = strlen(line);
	const char *at;

	for (at = t->s; at && *at; at = strchr(at, '\n') + 1)
		if (!strncmp(at, line, len) && at[len] == '\n')
			return true;
	return false;
}

static void append(struct text *t, const char *line)
{
	size_t len = strlen(line);

	t->s = realloc(t->s, t->len + len + 2);
	if (!t->s)
		die("out of memory");
	memcpy(t->s + t->len, line, len);
	t->len += len;
	t->s[t->len++] = '\n';
	t->s[t->len] = '\0';
}

static void read_lists(const struct conf *c, struct text *lists)
{
	size_t size = 0, i, n = c->napps + c->nuids;
	char *line = NULL, *app;
	struct app_bits a;
	int at = 0;

	while (getline(&line, &size, stdin) >= 0) {
		at++;
		line[strcspn(line, "\n")] = '\0';
		if (!strcmp(line, "end")) {
			free(line);
			return;
		}
		app = strpbrk(line, " \t");
		if (!app)
			die("line %d: expected SET PACKAGE[@USER], or end", at);
		*app++ = '\0';
		for (i = 0; i < c->napp_sets; i++)
			if (!strcmp(c->app_sets[i].name, line))
				break;
		if (i == c->napp_sets)
			die("line %d: %s: no such set of apps", at, line);
		if (!parse_app(app, &a))
			die("line %d: %s: not a package, or a package@user", at,
			    app);
		free(a.name);
		if (has(&lists[i], app))
			continue;
		if (++n > APPS_MAX)
			die("line %d: more than %d", at, APPS_MAX);
		append(&lists[i], app);
	}
	die("the last line is not end, nothing is changed");
}

static char *name_new(const struct app_set *set)
{
	char *name;

	if (asprintf(&name, "%s.new", set->file) < 0)
		die("out of memory");
	return name;
}

static void write_new(const struct app_set *set, const struct text *t)
{
	char *name = name_new(set);
	int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);

	if (fd < 0 || (t->len && write(fd, t->s, t->len) != (ssize_t)t->len) ||
	    fsync(fd))
		die("%s: %s", name, strerror(errno));
	close(fd);
	free(name);
}

void lists_set(const struct conf *c)
{
	struct text *lists = calloc(c->napp_sets + 1, sizeof(*lists));
	int one_at_a_time = open(CONF_DIR, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	char *name;
	size_t i;

	if (!lists)
		die("out of memory");
	if (!c->napp_sets)
		die(CONF_PATH
		    ": no set of apps, which is: set { app NAME { file(FILE) } }");
	read_lists(c, lists);
	if (one_at_a_time < 0 || flock(one_at_a_time, LOCK_EX))
		die(CONF_DIR ": %s", strerror(errno));
	for (i = 0; i < c->napp_sets; i++)
		write_new(&c->app_sets[i], &lists[i]);
	for (i = 0; i < c->napp_sets; i++) {
		name = name_new(&c->app_sets[i]);
		if (rename(name, c->app_sets[i].file))
			die("%s: %s", c->app_sets[i].file, strerror(errno));
		free(name);
	}
	if (!control_apps_changed())
		pr_warn("bpfroute is not running, this holds once it is");
}
