// SPDX-License-Identifier: GPL-2.0-or-later
/* The commands that ask what the kernel holds: those of src/show.c, and flows. It
 * prints as they do, with what is static there.
 */
#include "../src/show.c"
#include <arpa/inet.h>
#include "apps.h"
#include "flows.h"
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

/* What was decided of late. Of TCP it is when a connection began. */
void show_flows(void)
{
	struct flows flows = { .names = pin_open("config/outbound_names") };
	struct timespec now;

	clock_gettime(CLOCK_BOOTTIME, &now);
	flows.now = now.tv_sec;
	if (!entries_each(pin_open("config/flows"), sizeof(struct flow_key),
			  sizeof(struct flow_choice), each_choice, &flows))
		die("map flows: %s", strerror(errno));
	if (!entries_each(pin_open("config/refusals"),
			  sizeof(struct refusal_key), sizeof(struct refusal),
			  each_refusal, &flows))
		die("map refusals: %s", strerror(errno));
	lines_sort(&flows.lines);
	lines_print(&flows.lines, "flows", 0);
}
