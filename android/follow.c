// SPDX-License-Identifier: GPL-2.0-or-later
/* bpfroute app flows: what the kernel has decided of late, and from then on
 * what is new, by looking once in a while. Nothing is noted for this that is
 * not there anyway.
 */
#define pr_fmt(...) "flows: " __VA_ARGS__
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include "address.h"
#include "app.h"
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

/* A flow as it was told. Another one between the same two ends is another flow.
 */
struct told {
	struct flow_key key;
	struct flow_choice choice;
	__u32 id;
	__u32 began; /* the choice stays while a silent one goes on */
	bool ended, again;
};

/* What was refused, as it was told. */
struct refused {
	struct refusal_key key;
	struct refusal value;
	__u32 id;
};

struct tolds {
	struct told *t;
	size_t n;
};

static struct {
	struct in_use in_use;
	int flows, refusals;
	struct record_maps names;
	struct tolds told;
	struct refused *refused;
	size_t nrefused;
	struct rule_lines rules;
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

/* Room for one more than n. It doubles whenever n is a power of two. */
static void *room(void *array, size_t n, size_t size)
{
	if (n & (n - 1))
		return array;
	array = reallocarray(array, n ? 2 * n : 1, size);
	if (!array)
		die("out of memory");
	return array;
}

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
	to->all.t = room(to->all.t, to->all.n, sizeof(*t));
	t = &to->all.t[to->all.n++];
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

	cookies->c = room(cookies->c, cookies->n, sizeof(*cookies->c));
	cookies->c[cookies->n++] = cookie;
}

/* What the clock showed when the phone started, in milliseconds. The two clocks do
 * not go on at the same moment, so it is kept until the clock is set: what is told
 * twice has the same time both times.
 */
static long long started(void)
{
	struct timespec clock, up;
	static long long kept;
	long long ms;

	clock_gettime(CLOCK_REALTIME, &clock);
	clock_gettime(CLOCK_BOOTTIME, &up);
	ms = (clock.tv_sec - up.tv_sec) * 1000LL +
	     (clock.tv_nsec - up.tv_nsec) / 1000000;
	if (llabs(ms - kept) > 500)
		kept = ms;
	return kept;
}

long long app_clock(__u32 seconds)
{
	return started() / 1000 + seconds;
}

static bool is_over(const struct told *t, const struct cookies *open)
{
	if (t->key.proto == IPPROTO_UDP)
		return since_start() - t->choice.seen > UDP_IDLE;
	return !bsearch(&t->choice.cookie, open->c, open->n, sizeof(*open->c),
			by_number);
}

struct record_maps app_names_open(void)
{
	return (struct record_maps){
		.domains = bpf_obj_get(CONFIG_DIR "/domains"),
		.records = bpf_obj_get(PIN_DIR "/records"),
		.strings = bpf_obj_get(PIN_DIR "/strings"),
	};
}

void app_names_close(struct record_maps *names)
{
	int *const fds[] = { &names->domains, &names->records,
			     &names->strings };
	size_t i;

	for (i = 0; i < ARRAY_SIZE(fds); i++) {
		if (*fds[i] > 0)
			close(*fds[i]);
		*fds[i] = -1;
	}
}

void app_name_of(const struct record_maps *names, __u32 uid,
		 const struct ip *ip)
{
	const struct domain_key key = { .ip = *ip,
					.who = WHO(uid),
					.kind = ASKED_BY_PROCESS };
	struct known_domain known;
	const char *name = NULL;
	struct asked asked;

	if (names->domains >= 0 && published(names->domains, &key, &known) &&
	    record_read(names, &key, known.last, &asked))
		name = asked.name;
	app_string(name);
}

static bool read_proc(__u32 pid, const char *what, char *text, size_t size)
{
	char path[32];
	ssize_t n;
	int fd;

	snprintf(path, sizeof(path), "/proc/%u/%s", pid, what);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	n = fd < 0 ? -1 : read(fd, text, size - 1);
	if (fd >= 0)
		close(fd);
	text[n > 0 ? n : 0] = '\0';
	return n > 0;
}

/* The whole name of the process, which of an app begins with its package, or
 * NULL if it has gone. Its number may be another one's by now, which was
 * started later: that is the 20th word after the name in brackets,
 * proc_pid_stat(5).
 */
static const char *process_of(const struct flow_choice *f)
{
	static char text[1024];
	const char *at;
	int i;

	if (!f->pid || !read_proc(f->pid, "stat", text, sizeof(text)))
		return NULL;
	at = strrchr(text, ')');
	for (i = 0; at && i < 20; i++)
		at = strchr(at + 1, ' ');
	if (!at || strtoul(at + 1, NULL, 10) != f->pid_since ||
	    !read_proc(f->pid, "cmdline", text, sizeof(text)) || !*text)
		return NULL;
	return text;
}

/* What there is to say of a flow and of a refusal. */
static void tell_rest(const struct flow_key *key, const struct flow_choice *f)
{
	int line = f->config == now.in_use.id ?
			   rules_line(&now.rules, f->rule, f->uid, f->for_uid) :
			   -1;

	printf(",\"proto\":\"%s\",\"dst\":\"%s\",\"dport\":%u,\"uid\":%u,\"for_uid\":",
	       key->proto == IPPROTO_TCP ? "tcp" : "udp", ip_str(&key->daddr),
	       ntohs(key->dport), f->uid);
	if (f->for_uid)
		printf("%u", f->for_uid);
	else
		fputs("null", stdout);
	fputs(",\"process\":", stdout);
	app_string(process_of(f));
	printf(",\"out\":%u", f->out);
	if (line < 0)
		fputs(",\"rule\":null,\"gen\":null", stdout);
	else
		printf(",\"rule\":%d,\"gen\":%u", line + 1, now.rules.gen);
	fputs(",\"name\":", stdout);
	app_name_of(&now.names, f->uid, &key->daddr);
	puts("}");
}

static void tell_begin(const struct told *t)
{
	printf("{\"t\":\"begin\",\"id\":%u,\"ts\":%lld", t->id,
	       app_clock(t->began));
	tell_rest(&t->key, &t->choice);
}

static void tell_end(const struct told *t)
{
	if (now.live)
		printf("{\"t\":\"end\",\"id\":%u,\"ts\":%lld}\n", t->id,
		       (long long)time(NULL));
	else
		printf("{\"t\":\"end\",\"id\":%u,\"ts\":null}\n", t->id);
}

/* The new ones, the oldest first. Those that are over by now have ended at
 * once.
 */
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

/* Sorted by the flow. The same may be there twice: see entry.h. */
static void sort_told(struct told *told, size_t n)
{
	struct told *t;

	if (!n)
		return;
	qsort(told, n, sizeof(*told), by_flow);
	for (t = told + 1; t < told + n; t++)
		t->again = !by_flow(t, t - 1);
}

/* One that was there the last time. True if it is to be told as a new one: a
 * datagram may come long after the last one.
 */
static bool goes_on(struct told *t, const struct told *was,
		    const struct cookies *open)
{
	t->id = was->id;
	t->began = was->began;
	t->ended = was->ended;
	if (t->ended && t->key.proto == IPPROTO_UDP && !is_over(t, open)) {
		t->began = t->choice.seen;
		return true;
	}
	if (!t->ended && is_over(t, open)) {
		t->ended = true;
		tell_end(t);
	}
	return false;
}

/* Tells which ones have ended, and returns how many are new. */
static size_t compare(const struct tolds *all, const struct cookies *open,
		      struct told **news)
{
	struct told *was = now.told.t, *end = was + now.told.n, *t;
	size_t n = 0;

	for (t = all->t; t < all->t + all->n; t++) {
		if (t->again) {
			t->id = t[-1].id;
			t->ended = true;
			continue;
		}
		for (; was < end && by_flow(was, t) < 0; was++)
			if (!was->ended)
				tell_end(was);
		if (was == end || by_flow(was, t) || goes_on(t, was++, open))
			news[n++] = t;
	}
	for (; was < end; was++)
		if (!was->ended)
			tell_end(was);
	return n;
}

static void look(void)
{
	struct collected found = { .cleared = prog_cleared() };
	struct cookies open = {};
	struct told **news;

	if (!entries_each(now.flows, sizeof(struct flow_key),
			  sizeof(struct flow_choice), collect, &found)) {
		free(found.all.t);
		return;
	}
	/* after the flows, or one that has just begun would be over */
	connections_each_open(add_cookie, &open);
	if (open.n)
		qsort(open.c, open.n, sizeof(*open.c), by_number);
	sort_told(found.all.t, found.all.n);
	news = calloc(found.all.n + 1, sizeof(*news));
	if (!news)
		die("out of memory");
	tell_new(news, compare(&found.all, &open, news), &open);
	free(news);
	free(open.c);
	free(now.told.t);
	now.told = found.all;
}

static int by_refusal(const void *a, const void *b)
{
	const struct refused *x = a, *y = b;

	return memcmp(&x->key, &y->key, sizeof(x->key));
}

static int by_last(const void *a, const void *b)
{
	const struct refused *const *x = a, *const *y = b;

	if ((*x)->value.seen != (*y)->value.seen)
		return (*x)->value.seen < (*y)->value.seen ? -1 : 1;
	return 0;
}

struct refusals {
	struct refused *r;
	size_t n;
};

static void collect_refusal(void *ctx, const void *key, const void *value)
{
	struct refusals *all = ctx;
	struct refused *r;

	all->r = room(all->r, all->n, sizeof(*r));
	r = &all->r[all->n++];

	memset(r, 0, sizeof(*r));
	memcpy(&r->key, key, sizeof(r->key));
	memcpy(&r->value, value, sizeof(r->value));
}

static void tell_refused(const struct refused *r)
{
	const struct flow_key key = { .daddr = r->key.daddr,
				      .dport = r->key.dport,
				      .proto = r->key.proto };
	const struct flow_choice f = { .config = r->value.config,
				       .uid = r->key.uid,
				       .for_uid = r->key.for_uid,
				       .pid = r->value.pid,
				       .pid_since = r->value.pid_since,
				       .rule = r->value.rule,
				       .out = r->key.out };

	printf("{\"t\":\"refused\",\"id\":%u,\"ts\":%lld,\"last\":%lld,\"count\":%u",
	       r->id, app_clock(r->value.began), app_clock(r->value.seen),
	       r->value.count);
	tell_rest(&key, &f);
}

/* Each once, and again whenever there are more of it. One that counts less than
 * it did is another one: those from before were cleared.
 */
static void look_at_refusals(void)
{
	struct refusals all = {};
	struct refused *was, *r, **more;
	size_t n = 0, i;

	if (!entries_each(now.refusals, sizeof(struct refusal_key),
			  sizeof(struct refusal), collect_refusal, &all)) {
		free(all.r);
		return;
	}
	more = calloc(all.n + 1, sizeof(*more));
	if (!more)
		die("out of memory");
	if (all.n)
		qsort(all.r, all.n, sizeof(*all.r), by_refusal);
	for (r = all.r; r < all.r + all.n; r++) {
		was = now.nrefused ? bsearch(r, now.refused, now.nrefused,
					     sizeof(*r), by_refusal) :
				     NULL;
		r->id = was && was->value.count <= r->value.count ? was->id :
								    ++last_id;
		if (r > all.r && !by_refusal(r, r - 1))
			r->id = r[-1].id; /* the same twice: see entry.h */
		else if (!was || was->id != r->id ||
			 was->value.count != r->value.count)
			more[n++] = r;
	}
	if (n)
		rules_read(&now.rules);
	qsort(more, n, sizeof(*more), by_last);
	for (i = 0; i < n; i++)
		tell_refused(more[i]);
	free(more);
	free(now.refused);
	now.refused = all.r;
	now.nrefused = all.n;
}

static void close_all(void)
{
	if (now.flows > 0)
		close(now.flows);
	if (now.refusals > 0)
		close(now.refusals);
	now.flows = -1;
	now.refusals = -1;
	free(now.refused);
	now.refused = NULL;
	now.nrefused = 0;
	app_names_close(&now.names);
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

/* Of the configuration in use, whose tables are others than those before. */
static void open_all(void)
{
	now.flows = bpf_obj_get(CONFIG_DIR "/flows");
	now.refusals = bpf_obj_get(CONFIG_DIR "/refusals");
	now.names = app_names_open();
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
			look();
			look_at_refusals();
		}
		if (!now.live)
			puts("{\"t\":\"now\"}");
		now.live = true;
	} while (app_goes_on());
}

/* Nothing goes by them. */
void app_refusals_clear(void)
{
	struct refusals all = {};
	size_t i;

	now.refusals = bpf_obj_get(CONFIG_DIR "/refusals");
	if (now.refusals < 0)
		return;
	entries_each(now.refusals, sizeof(struct refusal_key),
		     sizeof(struct refusal), collect_refusal, &all);
	for (i = 0; i < all.n; i++)
		bpf_map_delete_elem(now.refusals, &all.r[i].key);
	free(all.r);
	close(now.refusals);
}
