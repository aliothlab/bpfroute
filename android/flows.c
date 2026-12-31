// SPDX-License-Identifier: GPL-2.0-or-later
/* Commands that display kernel state: those of src/show.c, and flows. The file
 * is included because flows uses its static functions.
 */
#include "../src/show.c"
#include <arpa/inet.h>
#include "apps.h"
#include "flows.h"
#include "load.h"
#include "bpf/android.h"

struct flows {
	struct lines lines;
	int names;
	__u32 now;
};

static void each_choice(void *ctx, const void *k, const void *value)
{
	const struct flow_choice *f = value;
	const struct flow_key *key = k;
	struct flows *flows = ctx;
	char **at = lines_add(&flows->lines);

	cell(&at[0], "%s", app_name(f->uid));
	cell(&at[1], "%s", key->proto == IPPROTO_TCP ? "TCP" : "UDP");
	cell(&at[2], is_v4(&key->daddr) ? "%s:%u" : "[%s]:%u",
	     ip_str(&key->daddr), ntohs(key->dport));
	cell(&at[3], "%s",
	     f->out == OUT_RELAY ? "hijack" : out_name(flows->names, f->out));
	cell(&at[4], "%u s ago", flows->now - f->seen);
}

static void each_refusal(void *ctx, const void *k, const void *value)
{
	const struct refusal_key *key = k;
	const struct refusal *r = value;
	struct flows *flows = ctx;
	char **at = lines_add(&flows->lines);

	cell(&at[0], "%s", app_name(key->uid));
	cell(&at[1], "%s", key->proto == IPPROTO_TCP ? "TCP" : "UDP");
	cell(&at[2], is_v4(&key->daddr) ? "%s:%u" : "[%s]:%u",
	     ip_str(&key->daddr), ntohs(key->dport));
	cell(&at[3], "%s, %u times", out_name(flows->names, key->out),
	     r->count);
	cell(&at[4], "%u s ago", flows->now - r->seen);
}

static void each_lookup(void *ctx, const void *k, const void *value)
{
	const struct refusal *r = value;
	const struct lookup *key = k;
	struct flows *flows = ctx;
	char **at = lines_add(&flows->lines);

	cell(&at[0], "%s", app_name(key->uid));
	cell(&at[1], "DNS");
	cell(&at[2], "%s", key->name);
	cell(&at[3], "%s, %u times", out_name(flows->names, OUT_REJECT),
	     r->count);
	cell(&at[4], "%u s ago", flows->now - r->seen);
}

/* Recent flows. For TCP, idle is the time since the connection was established.
 */
void show_flows(void)
{
	struct flows flows = { .names = pin_open("config/outbound_names") };

	flows.now = since_start();
	if (!entries_each(pin_open("config/flows"), sizeof(struct flow_key),
			  sizeof(struct flow_choice), each_choice, &flows))
		die("map flows: %s", strerror(errno));
	if (!entries_each(pin_open("config/refusals"),
			  sizeof(struct refusal_key), sizeof(struct refusal),
			  each_refusal, &flows))
		die("map refusals: %s", strerror(errno));
	if (!entries_each(pin_open("config/lookups"), sizeof(struct lookup),
			  sizeof(struct refusal), each_lookup, &flows))
		die("map lookups: %s", strerror(errno));
	lines_sort(&flows.lines);
	lines_print(&flows.lines, "flows", 0);
}
