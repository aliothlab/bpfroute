// SPDX-License-Identifier: GPL-2.0-or-later
/* The places of the outbounds: see place.h. */
#define pr_fmt(...) "load: " __VA_ARGS__
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include "conf.h"
#include "exits.h"
#include "pin.h"
#include "place.h"
#include "lib/strscpy.h"

struct exit_routing exit_routing(const struct conf_out *o)
{
	struct exit_routing e = {};

	if (!o->mark)
		return e;
	memcpy(e.name, o->name, sizeof(e.name));
	strscpy(e.oifname, o->oifname, sizeof(e.oifname));
	e.priority = conf->rule_priority;
	e.mark = o->mark;
	e.table = o->table;
	return e;
}

/* The interface and the table of an outbound are nothing that its programs know. */
static bool same_exit(const struct exit_routing *were,
		      const struct conf_out *o)
{
	const struct exit_routing is = exit_routing(o);
	__u32 i;

	for (i = 0; i < OUT_MAX; i++)
		if (exits_same(&were[i], &is))
			return true;
	return !o->mark;
}

void place_outbounds(struct conf *c, const struct exit_routing *were,
		     struct outbound *outs)
{
	int names = bpf_obj_get(CONFIG_DIR "/outbound_names");
	int outbounds = bpf_obj_get(CONFIG_DIR "/outbounds");
	struct conf_out placed[OUT_MAX] = {};
	struct outbound was[OUT_MAX] = {};
	bool new_place[OUT_MAX] = {};
	char was_names[OUT_MAX][OUT_NAME] = {};
	const struct conf_out *o;
	__u8 to[OUT_MAX];
	__u32 i, j;

	for (i = 0; i < OUT_MAX && names >= 0 && outbounds >= 0; i++) {
		bpf_map_lookup_elem(names, &i, was_names[i]);
		bpf_map_lookup_elem(outbounds, &i, &was[i]);
	}
	if (names >= 0)
		close(names);
	if (outbounds >= 0)
		close(outbounds);

	for (i = 0; i < (__u32)c->nouts; i++) {
		o = &c->outs[i];
		for (j = 0; j < OUT_MAX; j++)
			if (!strncmp(was_names[j], o->name, OUT_NAME) &&
			    was[j].port == o->port &&
			    was[j].owned == o->owned &&
			    was[j].owner == o->owner &&
			    was[j].mark == o->mark && same_exit(were, o))
				break;
		to[i] = j;
		if (j < OUT_MAX)
			placed[j] = *o;
	}
	for (i = 0; i < (__u32)c->nouts; i++) {
		if (to[i] < OUT_MAX)
			continue;
		for (j = 0; placed[j].name[0]; j++)
			;
		to[i] = j;
		placed[j] = c->outs[i];
		new_place[j] = true;
	}
	for (i = 0; i < OUT_MAX; i++) {
		new_place[i] |= was_names[i][0] && !placed[i].name[0];
		if (was_names[i][0] && new_place[i])
			outbound_log(
				LOG_INFO, was_names[i],
				"changed, resetting forwarded connections");
		outs[i] = (struct outbound){
			.port = placed[i].port,
			.owned = placed[i].owned,
			.owner = placed[i].owner,
			.gen = was[i].gen + new_place[i],
			.mark = placed[i].mark,
		};
	}
	for (i = 0; i < (__u32)c->nroutes; i++)
		if (c->routes[i].out < OUT_MAX)
			c->routes[i].out = to[c->routes[i].out];
	memcpy(c->outs, placed, sizeof(placed));
	c->nouts = OUT_MAX;
}
