// SPDX-License-Identifier: GPL-2.0-or-later
/* Slots of the outbounds, see place.h. */
#define pr_fmt(...) "load: " __VA_ARGS__
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include "conf.h"
#include "exits.h"
#include "pin.h"
#include "place.h"
#include "lib/strscpy.h"

struct path place_path(const struct conf_out *o)
{
	struct path p = {};

	if (!o->mark)
		return p;
	memcpy(p.name, o->name, sizeof(p.name));
	strscpy(p.oifname, o->oifname, sizeof(p.oifname));
	p.mark = o->mark;
	p.table = o->table;
	return p;
}

/* The programs do not store the interface and table of an outbound. */
static bool same_exit(const struct routing *was, const struct conf_out *o)
{
	const struct path is = place_path(o);
	__u32 i;

	for (i = 0; i < OUT_MAX; i++)
		if (exits_same(&was->paths[i], &is))
			return true;
	return !o->mark;
}

/* slots used by the attached programs */
struct present {
	char names[OUT_MAX][OUT_NAME];
	struct outbound outs[OUT_MAX];
	const struct routing *routing;
};

static void read_present(struct present *was)
{
	int names = bpf_obj_get(CONFIG_DIR "/outbound_names");
	int outbounds = bpf_obj_get(CONFIG_DIR "/outbounds");
	__u32 i;

	for (i = 0; i < OUT_MAX && names >= 0 && outbounds >= 0; i++) {
		bpf_map_lookup_elem(names, &i, was->names[i]);
		bpf_map_lookup_elem(outbounds, &i, &was->outs[i]);
	}
	if (names >= 0)
		close(names);
	if (outbounds >= 0)
		close(outbounds);
}

/* Slot of an unchanged outbound, or OUT_MAX. */
static __u32 find_place(const struct present *was, const struct conf_out *o)
{
	const struct outbound *w;
	__u32 i;

	for (i = 0; i < OUT_MAX; i++) {
		w = &was->outs[i];
		if (!strncmp(was->names[i], o->name, OUT_NAME) &&
		    w->port == o->port && w->owned == o->owned &&
		    w->owner == o->owner && w->mark == o->mark &&
		    same_exit(was->routing, o))
			break;
	}
	return i;
}

void place_outbounds(struct conf *c, const struct routing *before,
		     struct outbound *outs)
{
	struct present was = { .routing = before };
	struct conf_out placed[OUT_MAX] = {};
	bool new_place[OUT_MAX] = {};
	__u8 to[OUT_MAX];
	__u32 i, j;

	read_present(&was);
	for (i = 0; i < (__u32)c->nouts; i++) {
		to[i] = find_place(&was, &c->outs[i]);
		if (to[i] < OUT_MAX)
			placed[to[i]] = c->outs[i];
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
		new_place[i] |= was.names[i][0] && !placed[i].name[0];
		if (was.names[i][0] && new_place[i])
			outbound_log(
				LOG_INFO, was.names[i],
				"changed, resetting forwarded connections");
		outs[i] = (struct outbound){
			.port = placed[i].port,
			.owned = placed[i].owned,
			.announced = placed[i].shadowsocks,
			.owner = placed[i].owner,
			.gen = was.outs[i].gen + new_place[i],
			.mark = placed[i].mark,
		};
	}
	for (i = 0; i < (__u32)c->nroutes; i++)
		if (c->routes[i].out < OUT_MAX)
			c->routes[i].out = to[c->routes[i].out];
	memcpy(c->outs, placed, sizeof(placed));
	c->nouts = OUT_MAX;
}
