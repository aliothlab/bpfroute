// SPDX-License-Identifier: GPL-2.0-or-later
/* See rules.h. A list can change while its rule stays, so what is in it is read
 * from its file.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "rules: " __VA_ARGS__
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include "app.h"
#include "apps.h"
#include "conf.h"
#include "managed.h"
#include "map.h"
#include "pin.h"
#include "rules.h"
#include "bpf/android.h"
#include "lib/log.h"

void rules_put(bool held)
{
	const struct in_use in_use = { .id = skel->bss->cfg.id,
				       .nroutes = conf->nroutes,
				       .held = held,
				       .nouts = conf->nouts };
	struct route_text text;
	int set;
	__u32 i;

	for (i = 0; i < (__u32)conf->nroutes; i++) {
		memset(&text, 0, sizeof(text));
		snprintf(text.s, sizeof(text.s), "%s", conf->route_text[i]);
		text.kind = managed_kind(conf, i, &set);
		if (set >= 0 && snprintf(text.file, sizeof(text.file), "%s",
					 conf->app_sets[set].file) >=
					(int)sizeof(text.file))
			die("%s: longer than %zu bytes",
			    conf->app_sets[set].file, sizeof(text.file) - 1);
		map_set(skel->maps.route_texts, &i, &text);
	}
	i = 0;
	map_set(skel->maps.in_use, &i, &in_use);
}

bool rules_in_use(struct in_use *in_use)
{
	int fd = bpf_obj_get(CONFIG_DIR "/in_use");
	__u32 zero = 0;
	bool ok = fd >= 0 && !bpf_map_lookup_elem(fd, &zero, in_use) &&
		  in_use->id;

	if (fd >= 0)
		close(fd);
	return ok;
}

struct reading {
	struct rule_lines *l;
	const struct route_text *of;
	int route;
};

static struct rule_line *add(struct reading *r)
{
	struct rule_lines *l = r->l;

	if (!(l->n & (l->n - 1))) {
		l->line = reallocarray(l->line, l->n ? 2 * l->n : 1,
				       sizeof(*l->line));
		if (!l->line)
			die("out of memory");
	}
	l->line[l->n] = (struct rule_line){ .kind = r->of->kind,
					    .route = r->route,
					    .uid = UINT_MAX };
	return &l->line[l->n++];
}

static void add_app(void *ctx, const struct app_bits *app)
{
	struct reading *r = ctx;
	const char *arrow = strstr(r->of->s, "->");
	struct rule_line *line = add(r);
	char user[16] = "";

	if (app->user > 0)
		snprintf(user, sizeof(user), "@%d", app->user);
	if (asprintf(&line->text, "app(%s%s) %s", app->name, user,
		     arrow ? arrow : "") < 0)
		die("out of memory");
	line->app = true;
	line->all = app->user < 0;
	/* of the user alone, until the packages are read */
	line->uid = app->user < 0 ? 0 : app->user * PER_USER;
	free(app->name);
}

static bool names(const struct rule_line *line, const char *package)
{
	const char *name = line->text + strlen("app(");
	size_t len = strlen(package);

	return !strncmp(name, package, len) && strchr("@)", name[len]);
}

struct numbers {
	struct rule_lines *l;
	bool *found;
};

static void add_number(void *ctx, const char *name, __u32 uid)
{
	struct numbers *numbers = ctx;
	size_t i;

	for (i = 0; i < numbers->l->n; i++) {
		if (!numbers->l->line[i].app || numbers->found[i] ||
		    !names(&numbers->l->line[i], name))
			continue;
		numbers->l->line[i].uid += uid;
		numbers->found[i] = true;
	}
}

static void find_numbers(struct rule_lines *l)
{
	struct numbers numbers = { l, calloc(l->n + 1, sizeof(bool)) };
	size_t i;

	if (!numbers.found)
		die("out of memory");
	apps_installed(add_number, &numbers);
	for (i = 0; i < l->n; i++)
		if (!numbers.found[i])
			l->line[i].uid = UINT_MAX;
	free(numbers.found);
}

/* FNV-1a */
static __u32 digest(const struct rule_lines *l)
{
	__u32 sum = 0x811c9dc5;
	const char *s;
	size_t i;

	for (i = 0; i < l->n; i++)
		for (s = l->line[i].text; s == l->line[i].text || s[-1]; s++)
			sum = (sum ^ (__u8)*s) * 0x01000193;
	return sum;
}

void rules_read(struct rule_lines *l)
{
	struct rule_line *line;
	int texts = bpf_obj_get(CONFIG_DIR "/route_texts");
	struct route_text text;
	struct reading r = { .l = l, .of = &text };
	struct app_set set = { .file = text.file };
	struct in_use in_use;
	size_t i;
	__u32 n;

	for (i = 0; i < l->n; i++)
		free(l->line[i].text);
	free(l->line);
	*l = (struct rule_lines){};
	if (texts < 0 || !rules_in_use(&in_use)) {
		if (texts >= 0)
			close(texts);
		return;
	}
	for (n = 0; n < in_use.nroutes; n++) {
		if (bpf_map_lookup_elem(texts, &n, &text) ||
		    text.kind == RULE_OWN)
			continue;
		r.route = n;
		if (*text.file) {
			apps_in(&set, add_app, &r);
			continue;
		}
		line = add(&r);
		line->text = strdup(text.s);
		if (!line->text)
			die("out of memory");
	}
	close(texts);
	find_numbers(l);
	l->gen = digest(l);
}

int rules_line(const struct rule_lines *l, int route, __u32 uid, __u32 for_uid)
{
	const struct rule_line *line;

	for (line = l->line; line < l->line + l->n; line++) {
		if (line->route != route)
			continue;
		if (!line->app || line->uid == uid ||
		    (line->all && line->uid == uid % PER_USER))
			return line - l->line;
		if (for_uid && (line->uid == for_uid ||
				(line->all && line->uid == for_uid % PER_USER)))
			return line - l->line;
	}
	return -1;
}

void show_rules(void)
{
	static const char *const kinds[] = {
		[RULE_CONF] = "conf",	  [RULE_APP] = "app",
		[RULE_DNS] = "dns",	  [RULE_LAN] = "lan",
		[RULE_EXEMPT] = "exempt", [RULE_FINAL] = "final",
	};
	struct rule_lines l = {};
	size_t i;

	rules_read(&l);
	if (!l.n) {
		puts("{\"t\":\"rules\",\"gen\":null}");
		return;
	}
	printf("{\"t\":\"rules\",\"gen\":%u}\n", l.gen);
	for (i = 0; i < l.n; i++) {
		printf("{\"t\":\"rule\",\"n\":%zu,\"text\":", i + 1);
		app_string(l.line[i].text);
		printf(",\"kind\":\"%s\"}\n", kinds[l.line[i].kind]);
	}
}
