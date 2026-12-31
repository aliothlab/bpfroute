// SPDX-License-Identifier: GPL-2.0-or-later
/* bpfroute app flows: recent flows, followed by new ones. The maps are polled,
 * so that no additional events have to be recorded.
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

/* A flow that has been printed. The same addresses and ports may be used by
 * another flow later.
 */
struct told {
	struct flow_key key;
	struct flow_choice choice;
	__u32 id;
	__u32 began; /* kept when a UDP flow continues after a timeout */
	bool ended, again;
};

/* A rejected flow or lookup that has been printed. For a lookup, the address in
 * key is empty.
 */
struct refused {
	struct refusal_key key;
	char name[sizeof(((struct lookup *)0)->name)];
	struct refusal value;
	__u32 id;
};

struct tolds {
	struct told *t;
	size_t n;
};

static struct {
	struct in_use in_use;
	int flows, refusals, lookups;
	struct record_maps names;
	struct tolds told;
	struct refused *refused;
	size_t nrefused;
	struct rule_lines rules;
	/* initial output is complete, further flows are new */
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

/* Ensure that there is space for one more element. The size is doubled whenever
 * n is a power of two.
 */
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

/* Flows of the service itself and hijacked queries have no rule and are
 * skipped.
 */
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

/* Wall-clock time at boot in milliseconds. It is only updated when the clock is
 * set, because the two clocks are read at slightly different times and the same
 * event must always have the same time.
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

/* Command line of the process, which starts with the package name for apps, or
 * NULL if it has exited. Its start time, field 22 of proc_pid_stat(5), is
 * compared in case the PID has been reused.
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

static void tell_to(const struct flow_key *key)
{
	printf(",\"proto\":\"%s\",\"dst\":",
	       key->proto == IPPROTO_TCP ? "tcp" : "udp");
	app_string(is_zero(&key->daddr) ? NULL : ip_str(&key->daddr));
	printf(",\"dport\":%u", ntohs(key->dport));
}

/* Fields common to flows and rejected flows, except the name. */
static void tell_rest(const struct flow_key *key, const struct flow_choice *f)
{
	int line = f->config == now.in_use.id ?
			   rules_line(&now.rules, f->rule, f->uid, f->for_uid) :
			   -1;

	tell_to(key);
	printf(",\"uid\":%u,\"for_uid\":", f->uid);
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
}

static void tell_begin(const struct told *t)
{
	printf("{\"t\":\"begin\",\"id\":%u,\"ts\":%lld", t->id,
	       app_clock(t->began));
	tell_rest(&t->key, &t->choice);
	app_name_of(&now.names, t->choice.uid, &t->key.daddr);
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

/* Print new flows, oldest first. If a flow has already ended, that is printed
 * as well.
 */
static void tell_new(struct told **news, size_t n, const struct cookies *open)
{
	size_t i;

	if (!n)
		return;
	/* the lists may have changed */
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

/* Sort by flow. Iterating the map can return an entry twice, see entry.h. */
static void sort_told(struct told *told, size_t n)
{
	struct told *t;

	if (!n)
		return;
	qsort(told, n, sizeof(*told), by_flow);
	for (t = told + 1; t < told + n; t++)
		t->again = !by_flow(t, t - 1);
}

/* Update a known flow. Returns true if it must be printed again, because a
 * datagram was sent after the timeout.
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

/* Print flows that have ended. Returns the number of new ones. */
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
	/* read after the flows, so that new connections are not considered
	 * closed
	 */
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

	return memcmp(&x->key, &y->key, sizeof(x->key)) ?:
		       strcmp(x->name, y->name);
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

static struct refused *add_refused(struct refusals *all, const void *value)
{
	struct refused *r;

	all->r = room(all->r, all->n, sizeof(*r));
	r = &all->r[all->n++];
	memset(r, 0, sizeof(*r));
	memcpy(&r->value, value, sizeof(r->value));
	return r;
}

static void collect_refusal(void *ctx, const void *key, const void *value)
{
	struct refused *r = add_refused(ctx, value);

	memcpy(&r->key, key, sizeof(r->key));
}

static void collect_lookup(void *ctx, const void *key, const void *value)
{
	struct refused *r = add_refused(ctx, value);
	const struct lookup *lookup = key;

	r->key.uid = lookup->uid;
	r->key.dport = htons(53);
	r->key.proto = IPPROTO_UDP;
	r->key.out = OUT_REJECT;
	memcpy(r->name, lookup->name, sizeof(r->name));
}

static bool collect_refused(struct refusals *all)
{
	return entries_each(now.refusals, sizeof(struct refusal_key),
			    sizeof(struct refusal), collect_refusal, all) &&
	       entries_each(now.lookups, sizeof(struct lookup),
			    sizeof(struct refusal), collect_lookup, all);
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
	if (*r->name)
		app_string(r->name);
	else
		app_name_of(&now.names, f.uid, &key.daddr);
	puts("}");
}

/* Print rejected flows once, and again when the count increases. If the count
 * has decreased, the entry was cleared and is new.
 */
static void look_at_refusals(void)
{
	struct refusals all = {};
	struct refused *was, *r, **more;
	size_t n = 0, i;

	if (!collect_refused(&all)) {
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
			r->id = r[-1].id; /* duplicate, see entry.h */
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
	if (now.lookups > 0)
		close(now.lookups);
	now.flows = -1;
	now.refusals = -1;
	now.lookups = -1;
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

/* The maps are replaced when the configuration changes. */
static void open_all(void)
{
	now.flows = bpf_obj_get(CONFIG_DIR "/flows");
	now.refusals = bpf_obj_get(CONFIG_DIR "/refusals");
	now.lookups = bpf_obj_get(CONFIG_DIR "/lookups");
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

static void clear(const char *path)
{
	union {
		struct refusal_key refusal;
		struct lookup lookup;
	} key;
	int fd = bpf_obj_get(path);

	if (fd < 0)
		return;
	while (!bpf_map_get_next_key(fd, NULL, &key) &&
	       !bpf_map_delete_elem(fd, &key))
		;
	close(fd);
}

/* The entries are only used for display. */
void app_refusals_clear(void)
{
	clear(CONFIG_DIR "/refusals");
	clear(CONFIG_DIR "/lookups");
}
