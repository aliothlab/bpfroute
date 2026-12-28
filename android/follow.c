// SPDX-License-Identifier: GPL-2.0-or-later
/* bpfroute app flows: what the kernel has decided of late, and from then on what is
 * new, by looking once in a while. Nothing is noted for this that is not needed
 * anyway, but for the names of the system's processes: a program notes them for as
 * long as this process runs.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "flows: " __VA_ARGS__
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include "address.h"
#include "app.h"
#include "conf.h"
#include "connections.h"
#include "entry.h"
#include "load.h"
#include "pin.h"
#include "publish.h"
#include "records.h"
#include "rules.h"
#include "bpf/android.h"
#include "lib/compiler.h"
#include "lib/log.h"

/* A flow as it was told. Another one between the same two ends is another flow. */
struct told {
	struct flow_key key;
	struct flow_choice choice;
	__u32 id;
	__u32 began; /* the choice stays while a silent one goes on */
	bool ended;
};

struct tolds {
	struct told *t;
	size_t n;
};

static struct {
	struct in_use in_use;
	int flows, comms, system;
	struct record_maps names;
	struct tolds told;
	struct rule_lines rules;
	/* of the outbounds, 0 of one that is no proxy */
	__u16 ports[OUT_MAX];
	/* everything that is told from now on is new */
	bool live;
} now;

static __u32 last_id;

static int by_flow(const void *a, const void *b)
{
	const struct told *x = a, *y = b;
	int order = memcmp(&x->key, &y->key, sizeof(x->key));

	if (!order && x->choice.cookie != y->choice.cookie)
		order = x->choice.cookie < y->choice.cookie ? -1 : 1;
	if (!order && x->choice.began != y->choice.began)
		order = x->choice.began < y->choice.began ? -1 : 1;
	return order;
}

static int by_time(const void *a, const void *b)
{
	const struct told *const *x = a, *const *y = b;

	if ((*x)->began != (*y)->began)
		return (*x)->began < (*y)->began ? -1 : 1;
	return 0;
}

static int by_number(const void *a, const void *b)
{
	const __u64 *x = a, *y = b;

	return *x < *y ? -1 : *x > *y;
}

#define add_one(array, n)                                                  \
	({                                                                 \
		if (!((n) & ((n) - 1)))                                    \
			(array) = reallocarray((array), (n) ? 2 * (n) : 1, \
					       sizeof(*(array)));          \
		if (!(array))                                              \
			die("out of memory");                              \
		&(array)[(n)++];                                           \
	})

struct collected {
	struct tolds all;
	__u32 cleared;
};

/* This program's own, and queries that it has taken over, have no rule. */
static void collect(void *ctx, const void *key, const void *value)
{
	const struct flow_choice *f = value;
	struct collected *to = ctx;
	struct told *t;

	if (f->rule == RULE_MAX || f->out == OUT_RELAY ||
	    (to->cleared && f->began <= to->cleared))
		return;
	t = add_one(to->all.t, to->all.n);
	memset(t, 0, sizeof(*t));
	memcpy(&t->key, key, sizeof(t->key));
	t->choice = *f;
	t->began = f->began;
}

struct cookies {
	__u64 *c;
	size_t n;
};

static void add_cookie(void *ctx, __u64 cookie)
{
	struct cookies *cookies = ctx;

	*add_one(cookies->c, cookies->n) = cookie;
}

static __u32 since_start(void)
{
	struct timespec t;

	clock_gettime(CLOCK_BOOTTIME, &t);
	return t.tv_sec;
}

static long long by_clock(__u32 seconds)
{
	return (long long)time(NULL) - since_start() + seconds;
}

static bool refused(const struct flow_choice *f)
{
	return f->out == OUT_REJECT ||
	       (now.in_use.held && f->out < OUT_MAX && now.ports[f->out]);
}

static bool is_over(const struct told *t, const struct cookies *open)
{
	if (refused(&t->choice))
		return true;
	if (t->key.proto == IPPROTO_UDP)
		return since_start() - t->choice.seen > UDP_IDLE;
	return !bsearch(&t->choice.cookie, open->c, open->n, sizeof(*open->c),
			by_number);
}

static void tell_name(const struct told *t)
{
	const struct domain_key key = { .ip = t->key.daddr,
					.who = WHO(t->choice.uid),
					.kind = ASKED_BY_PROCESS };
	struct known_domain known;
	struct asked asked;

	fputs(",\"name\":", stdout);
	app_string(published(now.names.domains, &key, &known) &&
				   record_read(&now.names, &key, known.last,
					       &asked) ?
			   asked.name :
			   NULL);
}

static void tell_begin(const struct told *t)
{
	const struct flow_choice *f = &t->choice;
	int line = f->config == now.in_use.id ?
			   rules_line(&now.rules, f->rule, f->uid, f->for_uid) :
			   -1;
	char comm[16];

	printf("{\"t\":\"begin\",\"id\":%u,\"ts\":%lld,\"proto\":\"%s\","
	       "\"dst\":\"%s\",\"dport\":%u,\"uid\":%u,\"for_uid\":",
	       t->id, by_clock(t->began),
	       t->key.proto == IPPROTO_TCP ? "tcp" : "udp",
	       ip_str(&t->key.daddr), ntohs(t->key.dport), f->uid);
	if (f->for_uid)
		printf("%u", f->for_uid);
	else
		fputs("null", stdout);
	fputs(",\"comm\":", stdout);
	app_string(f->uid == UID_SYSTEM &&
				   !bpf_map_lookup_elem(now.comms, &f->cookie,
							comm) ?
			   comm :
			   NULL);
	printf(",\"out\":%u", f->out);
	if (line < 0)
		fputs(",\"rule\":null,\"gen\":null", stdout);
	else
		printf(",\"rule\":%d,\"gen\":%u", line + 1, now.rules.gen);
	tell_name(t);
	puts("}");
}

static void tell_end(const struct told *t)
{
	if (now.live)
		printf("{\"t\":\"end\",\"id\":%u,\"ts\":%lld}\n", t->id,
		       (long long)time(NULL));
	else
		printf("{\"t\":\"end\",\"id\":%u,\"ts\":null}\n", t->id);
}

/* The new ones, the oldest first. Those that are over by now have ended at once. */
static void tell_new(struct told **news, size_t n, const struct cookies *open)
{
	size_t i;

	if (!n)
		return;
	/* a list may have changed since the last time */
	rules_read(&now.rules);
	qsort(news, n, sizeof(*news), by_time);
	for (i = 0; i < n; i++) {
		news[i]->id = ++last_id;
		tell_begin(news[i]);
		news[i]->ended = is_over(news[i], open);
		if (news[i]->ended)
			tell_end(news[i]);
	}
}

static void look(void)
{
	struct collected found = { .cleared = prog_cleared() };
	struct cookies open = {};
	struct told *was = now.told.t, *end = was + now.told.n, *t, **news;
	size_t n = 0;
	int order;

	if (!entries_each(now.flows, sizeof(struct flow_key),
			  sizeof(struct flow_choice), collect, &found)) {
		free(found.all.t);
		return;
	}
	/* after the flows, or one that has just begun would be over */
	connections_each_open(add_cookie, &open);
	if (open.n)
		qsort(open.c, open.n, sizeof(*open.c), by_number);
	if (found.all.n)
		qsort(found.all.t, found.all.n, sizeof(*t), by_flow);
	news = calloc(found.all.n + 1, sizeof(*news));
	if (!news)
		die("out of memory");
	for (t = found.all.t; t < found.all.t + found.all.n; t++) {
		/* the same twice: see entry.h */
		if (t > found.all.t && !by_flow(t, t - 1)) {
			t->id = t[-1].id;
			t->ended = true;
			continue;
		}
		order = -1;
		while (was < end && (order = by_flow(was, t)) < 0) {
			if (!was->ended)
				tell_end(was);
			was++;
		}
		if (was < end && !order) {
			t->id = was->id;
			t->began = was->began;
			t->ended = was->ended;
			was++;
			if (t->ended && t->key.proto == IPPROTO_UDP &&
			    !is_over(t, &open)) {
				t->began = t->choice.seen;
				news[n++] = t;
			} else if (!t->ended && is_over(t, &open)) {
				t->ended = true;
				tell_end(t);
			}
		} else {
			news[n++] = t;
		}
	}
	for (; was < end; was++)
		if (!was->ended)
			tell_end(was);
	tell_new(news, n, &open);
	free(news);
	free(open.c);
	free(now.told.t);
	now.told = found.all;
}

static void close_all(void)
{
	int *const fds[] = { &now.flows,	 &now.comms,
			     &now.system,	 &now.names.domains,
			     &now.names.records, &now.names.strings };
	size_t i;

	for (i = 0; i < ARRAY_SIZE(fds); i++) {
		if (*fds[i] > 0)
			close(*fds[i]);
		*fds[i] = -1;
	}
	free(now.told.t);
	now.told = (struct tolds){};
	now.live = false;
}

static void tell_outbounds(void)
{
	int names = bpf_obj_get(CONFIG_DIR "/outbound_names");
	int outbounds = bpf_obj_get(CONFIG_DIR "/outbounds");
	char name[OUT_NAME + 1] = "";
	struct outbound o;
	__u32 i;

	printf("{\"t\":\"hello\",\"v\":1,\"version\":\"" VERSION
	       "\",\"outs\":{");
	for (i = 0; i < now.in_use.nouts; i++) {
		if (bpf_map_lookup_elem(names, &i, name) ||
		    bpf_map_lookup_elem(outbounds, &i, &o))
			continue;
		now.ports[i] = o.port;
		printf("\"%u\":{\"name\":", i);
		app_string(name);
		printf(",\"type\":\"%s\"},", o.port ? "shadowsocks" : "direct");
	}
	if (now.in_use.nouts)
		printf("\"%u\":{\"name\":\"reject\",\"type\":\"reject\"}",
		       OUT_REJECT);
	puts("}}");
	if (names >= 0)
		close(names);
	if (outbounds >= 0)
		close(outbounds);
}

/* The names of the system's processes from now on. It goes with the descriptor, however
 * this process ends. A program is attached once: if another process has it, this one
 * has the names as well and takes its place when that ends.
 */
static void watch_system(void)
{
	int prog;

	if (now.system >= 0)
		return;
	prog = bpf_obj_get(PIN_DIR "/system_connects");
	if (prog < 0)
		return;
	now.system = bpf_raw_tracepoint_open(NULL, prog);
	if (now.system < 0 && errno != EEXIST)
		pr_ratelimited(LOG_WARNING, "system_connects: %s",
			       strerror(errno));
	close(prog);
}

/* Of the configuration in use, whose tables are others than those before. */
static void open_all(void)
{
	now.flows = bpf_obj_get(CONFIG_DIR "/flows");
	now.comms = bpf_obj_get(CONFIG_DIR "/comms");
	now.names.domains = bpf_obj_get(CONFIG_DIR "/domains");
	now.names.records = bpf_obj_get(PIN_DIR "/records");
	now.names.strings = bpf_obj_get(PIN_DIR "/strings");
}

void show_app_flows(void)
{
	struct in_use in_use;
	bool first = true;

	do {
		if (!rules_in_use(&in_use))
			in_use = (struct in_use){};
		if (first || in_use.id != now.in_use.id) {
			close_all();
			now.in_use = in_use;
			tell_outbounds();
			if (in_use.id)
				open_all();
		}
		first = false;
		if (in_use.id) {
			watch_system();
			look();
		}
		if (!now.live)
			puts("{\"t\":\"now\"}");
		now.live = true;
	} while (app_goes_on());
}
