// SPDX-License-Identifier: GPL-2.0-or-later
/* records-check: records of DNS queries, using tables in memory in place of the
 * BPF maps. Runs without privileges.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include "../../src/bpf/abi.h"
#include "../../src/entry.h"
#include "../../src/lib/compiler.h"
#include "../../src/publish.h"

#define PLACES 512
/* maximum number of entries in a table */
#define ENTRIES (PLACES * 9)
#define KEY 72
#define VALUE 64

enum { DOMAINS, RECORDS, STRINGS, PROGRAMS, NUMBERED, FLUSHES, TABLES };

static struct {
	size_t key, value;
	int n;
	char keys[ENTRIES][KEY] __aligned(8);
	char values[ENTRIES][VALUE] __aligned(8);
} tables[TABLES] = {
	[DOMAINS] = { .key = sizeof(struct domain_key),
		      .value = sizeof(struct known_domain) },
	[RECORDS] = { .key = sizeof(__u32), .value = sizeof(struct record) },
	[STRINGS] = { .key = sizeof(__u64),
		      .value = sizeof(struct string_part) },
	[PROGRAMS] = { .key = sizeof(struct program), .value = sizeof(__u64) },
	[NUMBERED] = { .key = sizeof(__u32), .value = sizeof(__u64) },
	[FLUSHES] = { .key = sizeof(__u32), .value = sizeof(__u32) },
};

static __u32 places, flushes;
static bool refuse;

/* number of writes before the daemon is killed, -1 for never */
static int left = -1;
static jmp_buf killed;

static void one_write(void)
{
	if (left >= 0 && !left--)
		longjmp(killed, 1);
}

static void *find(int fd, const void *key)
{
	int i;

	for (i = 0; i < tables[fd].n; i++)
		if (!memcmp(tables[fd].keys[i], key, tables[fd].key))
			return tables[fd].values[i];
	return NULL;
}

static void set(int fd, const void *key, const void *value)
{
	void *to = find(fd, key);

	if (!to) {
		if (tables[fd].n == ENTRIES ||
		    ((fd == DOMAINS || fd == RECORDS || fd == PROGRAMS) &&
		     tables[fd].n == (int)places))
			abort();
		to = tables[fd].values[tables[fd].n];
		memcpy(tables[fd].keys[tables[fd].n++], key, tables[fd].key);
	}
	memcpy(to, value, tables[fd].value);
}

bool publish_data(int fd, const void *key, const void *value, size_t len)
{
	one_write();
	if (len != tables[fd].value)
		abort();
	if (refuse)
		return false;
	set(fd, key, value);
	return true;
}

bool publish_once(int fd, const void *key, const void *value)
{
	one_write();
	if (refuse)
		return false;
	if (find(fd, key))
		abort();
	set(fd, key, value);
	return true;
}

bool published_data(int fd, const void *key, void *value, size_t len)
{
	const void *from = find(fd, key);

	if (len != tables[fd].value)
		abort();
	if (from)
		memcpy(value, from, len);
	errno = ENOENT;
	return from;
}

void unpublish(int fd, const void *key)
{
	char *value = find(fd, key);
	int i, last_one;

	one_write();
	if (!value)
		return;
	i = (value - tables[fd].values[0]) / VALUE;
	last_one = --tables[fd].n;
	memcpy(tables[fd].keys[i], tables[fd].keys[last_one], KEY);
	memcpy(tables[fd].values[i], tables[fd].values[last_one], VALUE);
}

bool entries_each(int fd, size_t key_size, size_t value_size,
		  void (*each)(void *ctx, const void *key, const void *value),
		  void *ctx)
{
	int i;

	if (key_size != tables[fd].key || value_size != tables[fd].value)
		abort();
	for (i = 0; i < tables[fd].n; i++)
		each(ctx, tables[fd].keys[i], tables[fd].values[i]);
	return true;
}

static int fake_lookup(int fd, const void *key, void *value)
{
	const void *from = find(fd, key);

	if (fd == FLUSHES)
		from = &flushes;
	if (from)
		memcpy(value, from, tables[fd].value);
	else if (fd == NUMBERED)
		memset(value, 0, tables[fd].value);
	return from || fd == NUMBERED ? 0 : -1;
}

static int fake_update(int fd, const void *key, const void *value, __u64 flags)
{
	(void)flags;
	one_write();
	set(fd, key, value);
	return 0;
}

/* Memory owned by the process, freed when it is killed. */
static void *memory[4096];

static void **place_in_memory(const void *p)
{
	int i;

	for (i = 0; memory[i] != p; i++)
		;
	return &memory[i];
}

static void *fake_calloc(size_t n, size_t len)
{
	return *place_in_memory(NULL) = calloc(n, len);
}

static void *fake_reallocarray(void *p, size_t n, size_t len)
{
	void **at = place_in_memory(p);

	return *at = realloc(p, n * len);
}

static void fake_free(void *p)
{
	if (!p)
		return;
	*place_in_memory(p) = NULL;
	free(p);
}

#undef DOMAINS_MAX
#define DOMAINS_MAX places
#define bpf_map_lookup_elem fake_lookup
#define bpf_map_update_elem fake_update
#define calloc fake_calloc
#define reallocarray fake_reallocarray
#define free fake_free
#include "../../src/records.c"
#include "../../src/lib/strscpy.h"
#undef calloc
#undef reallocarray
#undef free

static struct conf given;
const struct conf *conf = &given;
static int failed;

static void check(const char *what, bool ok)
{
	if (!ok) {
		failed++;
		printf("# FAIL %s\n", what);
	}
}

void log_die(const char *fmt, ...)
{
	(void)fmt;
	exit(1);
}

void log_line(int level, const char *fmt, ...)
{
	(void)level;
	(void)fmt;
}

bool log_ratelimited(struct ratelimit *limit, int level, const char *fmt, ...)
{
	(void)limit;
	(void)level;
	(void)fmt;
	return true;
}

/* The configuration under test: the length of a name determines the conditions
 * it matches.
 */
static __u64 meets[DNS_NAME];

__u64 domain_bits(const struct conf *c, const char *name)
{
	(void)c;
	return meets[strlen(name)];
}

static void configure(__u64 factor, __u64 must)
{
	int i;

	for (i = 0; i < DNS_NAME; i++)
		meets[i] = i * factor;
	given.must = must;
}

static const struct record_maps fds = { DOMAINS,  RECORDS,  STRINGS,
					PROGRAMS, NUMBERED, FLUSHES };

/* Start the daemon with a new configuration. */
static void start(void)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(memory); i++) {
		free(memory[i]);
		memory[i] = NULL;
	}
	tables[DOMAINS].n = 0;
	last = 0;
	records_init(&fds);
}

static void reset(__u32 n)
{
	int fd;

	places = n;
	for (fd = 0; fd < TABLES; fd++)
		tables[fd].n = 0;
	configure(1, 0);
	start();
}

static struct dns_query_src process(__u64 pid, __u64 cgroup, const char *proc)
{
	struct dns_query_src q = { .noted.source = pid,
				   .program.cgroup = cgroup };

	strscpy(q.program.proc, proc, sizeof(q.program.proc));
	return q;
}

static struct dns_query_src lan_host(__u64 mac)
{
	return (struct dns_query_src){ .noted.source = mac, .ifindex = 3 };
}

static struct ip address(__u32 addr)
{
	return (struct ip){ .a[3] = htonl(addr) };
}

static char other[DNS_NAME];

static bool answer(const struct dns_query_src *q, __u32 addr, const char *name)
{
	struct ip ip = address(addr);

	return records_put(q, &ip, name, other);
}

/* Whether there is a conflict with this name. */
static bool conflicts(const struct dns_query_src *q, __u32 addr,
		      const char *name, const char *with)
{
	strscpy(other, "no message", sizeof(other));
	return answer(q, addr, name) && !strcmp(other, with);
}

static struct domain_key key_by(int kind, const struct dns_query_src *q,
				__u32 addr)
{
	struct domain_key key = { .ip = address(addr),
				  .kind = kind,
				  .who = q->noted.source };
	const __u64 *n;

	if (kind == ASKED_BY_PROGRAM) {
		n = find(PROGRAMS, &q->program);
		key.who = n ? *n : 0;
	}
	return key;
}

/* the bits found by the BPF programs, -1 for none */
static long long bits_of(int kind, const struct dns_query_src *q, __u32 addr)
{
	struct domain_key key = key_by(kind, q, addr);
	const struct known_domain *known = find(DOMAINS, &key);

	return known && known->flushed == flushes ? (long long)known->bits : -1;
}

#define BY(kind, q, addr) bits_of(ASKED_BY_##kind, q, addr)

static __u32 names_kept(void)
{
	return tables[RECORDS].n;
}

static void who_asked(void)
{
	struct dns_query_src a = process(1, 10, "a"), b = process(2, 10, "a"),
			     c = process(3, 10, "c"), d = process(4, 11, "a"),
			     none = process(5, 10, ""), device = lan_host(1);

	reset(128);
	check("first response: no conflict", !answer(&a, 1, "x"));
	check("same rules again: no conflict", !answer(&a, 1, "y"));
	check("other rules: conflict", conflicts(&a, 1, "xy", "y"));
	check("other process of the same program: conflict",
	      conflicts(&b, 1, "x", "xy"));
	check("other program: no conflict", !answer(&c, 1, "xyz"));
	check("separate record for each process",
	      BY(PROCESS, &a, 1) == 2 && BY(PROCESS, &b, 1) == 1);
	check("the record of the program is the last one",
	      BY(PROGRAM, &a, 1) == 1);
	check("separate record for another program",
	      BY(PROGRAM, &c, 1) == 3 && BY(PROGRAM, &d, 1) == -1 &&
		      BY(LAN, &device, 1) == -1);
	answer(&device, 1, "xyzw");
	check("separate record for a LAN device, distinct from a process with the same number",
	      BY(LAN, &device, 1) == 4 && BY(PROCESS, &a, 1) == 2);
	answer(&none, 1, "xyzw");
	check("no file name: no record of a program",
	      BY(PROCESS, &none, 1) == 4 && BY(PROGRAM, &none, 1) == -1);
}

/* A client that makes ever more queries must not evict entries of clients below
 * their share.
 */
static void fair(void)
{
	struct dns_query_src few = process(1, 10, "few"),
			     some = process(2, 11, "some"), lan1 = lan_host(1),
			     lan2 = lan_host(2);
	struct dns_query_src many = process(0, 12, "many");
	bool kept = true, latest = true, oldest = true, gone;
	__u32 i, j;

	reset(256);
	for (i = 0; i < 4; i++) {
		answer(&few, i, "few");
		answer(&some, i, "some");
		answer(&lan1, i, "lan");
	}
	for (i = 100; i < 4000; i++) {
		many.noted.source = i;
		answer(&many, i, "a domain");
		answer(&lan2, i, "a domain");
		for (j = 0; j < 4; j++)
			kept &= BY(PROCESS, &few, j) == 3 &&
				BY(PROGRAM, &few, j) == 3 &&
				BY(PROCESS, &some, j) == 4 &&
				BY(PROGRAM, &some, j) == 4 &&
				BY(LAN, &lan1, j) == 3;
		latest &= BY(PROCESS, &many, i) == 8 &&
			  BY(PROGRAM, &many, i) == 8 && BY(LAN, &lan2, i) == 8;
	}
	check("sources with few records keep all", kept);
	check("the last response is recorded", latest);
	for (i = 3999, gone = false; i >= 100; i--) {
		gone |= BY(PROGRAM, &many, i) == -1;
		oldest &= gone == (BY(PROGRAM, &many, i) == -1);
	}
	check("the oldest records of the largest source are evicted",
	      gone && oldest);
	check("no more than necessary", names_kept() > places - EVICTED);
}

/* LAN devices with any number of names must not evict entries of local
 * programs.
 */
static void sides(void)
{
	struct dns_query_src here = process(1, 10, "here"), another;
	struct dns_query_src there = lan_host(1);
	bool kept = true;
	__u32 i, j;

	reset(256);
	for (i = 0; i < 64; i++)
		answer(&here, i, "here");
	for (i = 100; i < 4000; i++) {
		another = lan_host(i);
		answer(&another, i, "x");
	}
	for (j = 0; j < 64; j++)
		kept &= BY(PROCESS, &here, j) == 4 &&
			BY(PROGRAM, &here, j) == 4;
	check("many MAC addresses: half of the records are reserved for this host",
	      kept);
	reset(256);
	for (i = 0; i < 128; i++)
		answer(&there, i, "there");
	for (i = 100; i < 4000; i++) {
		another = process(i, i, "other");
		answer(&another, i, "x");
	}
	for (j = 0; j < 128; j++)
		kept &= BY(LAN, &there, j) == 5;
	check("many programs: half of the records are reserved for the LAN",
	      kept);
}

static void refused(void)
{
	struct dns_query_src a = process(1, 10, "a");
	bool right = true;
	__u32 i;

	reset(128);
	for (i = 0; i < 1000; i++) {
		refuse = i % 3 == 0;
		answer(&a, i % 100, "x");
		refuse = false;
		answer(&a, 200, "xy");
		right &= BY(PROCESS, &a, 200) == 2;
	}
	check("consistent after a failed write", right);
}

static void flushed_all(void)
{
	struct dns_query_src a = process(1, 10, "a"), b = lan_host(7);
	bool right = true;
	__u32 round, i;

	reset(128);
	for (round = 0; round < 5; round++) {
		for (i = 0; i < 60; i++)
			answer(&a, i, "x");
		answer(&b, 1, "x");
		flushes++;
		right &= BY(PROCESS, &a, 1) == -1;
		answer(&b, 2, "xy");
		right &= BY(LAN, &b, 1) == -1 && BY(LAN, &b, 2) == 2 &&
			 names_kept() == 1 && tables[DOMAINS].n == 1;
	}
	check("empty after a flush", right);
	answer(&a, 1, "x");
	flushes++;
	start();
	check("also for the next daemon", !names_kept() && !tables[DOMAINS].n &&
						  !tables[STRINGS].n &&
						  !tables[PROGRAMS].n);
}

/* a bit for each length of a name used here */
static __u32 bit_of(size_t length)
{
	return 1u << (length < 10 ? length : 9 + length / 10);
}

/* Lengths of the names with must that a BPF program finds from this entry on.
 */
static __u32 must_names(const struct domain_key *key)
{
	const struct known_domain *known = find(DOMAINS, key);
	__u32 at, seen = 0;
	struct asked a;

	for (at = known->must; at; at = a.next) {
		if (!record_read(&fds, key, at - 1, &a) ||
		    seen & bit_of(strlen(a.name)))
			return -1;
		seen |= bit_of(strlen(a.name));
	}
	return seen;
}

/* Evicted entries no longer count, the remaining ones do. */
static void pushed_out(void)
{
	static const char must1[] = "x", must2[] = "xy", plain[] = "xyzw";
	struct dns_query_src a = process(1, 10, "a"), b = process(1, 11, "b");
	struct domain_key key = key_by(ASKED_BY_PROCESS, &a, 1);
	__u32 i;

	/* evicts one record at a time */
	reset(16);
	given.must = 3;
	answer(&a, 1, must1);
	answer(&a, 1, plain);
	check("record with must is kept after another name",
	      BY(PROCESS, &a, 1) == 5);
	for (i = 2; BY(PROCESS, &a, 1) == 5 && i < 1000; i++)
		answer(&a, i, plain);
	check("removed: the later name is kept", BY(PROCESS, &a, 1) == 4);
	for (; BY(PROCESS, &a, 1) == 4 && i < 1000; i++)
		answer(&a, i, plain);
	check("no names left", BY(PROCESS, &a, 1) == -1);

	reset(16);
	given.must = 3;
	answer(&a, 1, must1);
	check("a later name conflicts with the one with must",
	      conflicts(&a, 1, plain, must1));
	check("also if it was the last one already",
	      conflicts(&a, 1, plain, must1));
	check("the one with must conflicts with the later name",
	      conflicts(&a, 1, must1, plain));

	reset(16);
	given.must = 3;
	answer(&a, 1, must1);
	answer(&a, 1, must2);
	answer(&a, 1, plain);
	check("both are kept",
	      BY(PROCESS, &a, 1) == 7 && must_names(&key) == 6);
	for (i = 2; BY(PROCESS, &a, 1) == 7 && i < 1000; i++)
		answer(&a, i, plain);
	check("one of the two is kept",
	      BY(PROCESS, &a, 1) == 6 && must_names(&key) == 4);

	reset(16);
	given.must = 3;
	answer(&a, 1, must1);
	answer(&b, 1, plain);
	for (i = 2; BY(PROCESS, &a, 1) == 5 && i < 1000; i++)
		answer(&b, i, plain);
	check("the later name is evicted first, the one with must is kept",
	      BY(PROCESS, &a, 1) == 1);
}

/* Reference model: a list of all queries in order. Names have one to three
 * labels.
 */
#define ASKS_MAX 4096
#define ADDRESSES 2
#define LENGTHS 9
#define LETTERS 10

struct ask {
	int kind;
	__u32 addr;
	struct dns_query_src who;
	int length;
};

struct model {
	int n;
	struct ask asks[ASKS_MAX];
};

/* whether the BPF programs treat both as the same source */
static bool same_who(const struct ask *a, const struct ask *b)
{
	return a->kind == b->kind && a->addr == b->addr &&
	       (a->kind == ASKED_BY_PROGRAM ?
			!memcmp(&a->who.program, &b->who.program,
				sizeof(a->who.program)) :
			a->who.noted.source == b->who.noted.source);
}

static void model_ask(struct model *m, int kind, const struct dns_query_src *q,
		      __u32 addr, int length)
{
	struct ask ask = { kind, addr, *q, length };
	int i;

	for (i = 0; i < m->n; i++) {
		if (m->asks[i].length == length &&
		    same_who(&m->asks[i], &ask)) {
			memmove(&m->asks[i], &m->asks[i + 1],
				(m->n - i - 1) * sizeof(m->asks[0]));
			m->n--;
			break;
		}
	}
	m->asks[m->n++] = ask;
}

/* Every record has its strings, and there are no others. */
static bool strings_agree(void)
{
	static __u64 seen[2 * PLACES];
	int i, j, k, n = 0, parts = 0, programs = 0;
	const struct record *r;
	const struct string_part *part;
	__u64 held[2], key;

	for (i = 0; i < tables[RECORDS].n; i++) {
		r = (const void *)tables[RECORDS].values[i];
		held[0] = r->name;
		held[1] = r->program;
		for (k = 0; k < 2; k++) {
			if (!held[k] && r->kind == ASKED_BY_LAN)
				continue;
			for (j = 0; j < n && seen[j] != held[k]; j++)
				;
			if (j < n)
				continue;
			seen[n++] = held[k];
			programs += k;
			for (j = 0; j < (k ? 2 : 7); j++, parts++) {
				key = string_key(held[k], j);
				part = find(STRINGS, &key);
				if (!part)
					return false;
				if (!k && !part->s[STRING_PART - 1])
					break;
			}
			parts += !k;
		}
	}
	return parts == tables[STRINGS].n && programs == tables[PROGRAMS].n;
}

/* Whether the tables contain exactly what follows from the queries. */
static bool agrees(const struct model *m)
{
	const struct known_domain *known;
	int i, j, keys = 0, latest;
	const struct ask *ask;
	struct domain_key key;
	__u32 all, stay;
	struct asked a;
	__u64 bits;

	if ((int)names_kept() != m->n || !strings_agree())
		return false;
	for (i = 0; i < m->n; i++) {
		ask = &m->asks[i];
		for (j = 0; j < i && !same_who(&m->asks[j], ask); j++)
			;
		if (j < i)
			continue;
		keys++;
		bits = 0;
		all = 0;
		stay = 0;
		latest = 0;
		for (j = i; j < m->n; j++) {
			if (!same_who(&m->asks[j], ask))
				continue;
			latest = m->asks[j].length;
			all |= bit_of(latest);
			if (meets[latest] & conf->must)
				stay |= bit_of(latest);
			bits |= meets[latest] & conf->must;
		}
		bits |= meets[latest];
		key = key_by(ask->kind, &ask->who, ask->addr);
		known = find(DOMAINS, &key);
		if (!known || known->bits != bits ||
		    known->flushed != flushes ||
		    !record_read(&fds, &key, known->last, &a) ||
		    (int)strlen(a.name) != latest || must_names(&key) != stay)
			return false;
		for (j = 0; j < (int)places; j++)
			if (record_read(&fds, &key, j, &a))
				all &= ~bit_of(strlen(a.name));
		if (all)
			return false;
	}
	return keys == tables[DOMAINS].n;
}

/* Reload with a configuration in which the names match other conditions. */
static void reconfigure(void)
{
	int i;

	for (i = 1; i <= LENGTHS; i++)
		meets[i * LETTERS] = random() & random() & 0xff;
	given.must = random() & random() & 0xff;
}

/* The daemon may be killed repeatedly during startup. */
static void restart(void)
{
	setjmp(killed);
	left = random() % 2 ? random() % 20 : -1;
	start();
	left = -1;
}

static void at_random(int steps)
{
	static struct model now, half, both;
	static struct model *const outcomes[] = { &now, &half, &both };
	const struct dns_query_src who[] = {
		process(1, 10, "a"), process(2, 10, "a"), process(3, 11, "a"),
		process(3, 10, "b"), process(4, 10, ""),  lan_host(1),
		lan_host(2),
	};
	const struct dns_query_src *q;
	static char name[LENGTHS * LETTERS + 1];
	static int step, length, killings, k;
	__u32 addr;

	reset(512);
	now.n = 0;
	for (step = 0; step < steps; step++) {
		switch (random() % 64) {
		case 0:
			flushes++;
			now.n = 0;
			break;
		case 1:
		case 2:
		case 3:
			reconfigure();
			restart();
			break;
		default:
			break;
		}
		q = &who[random() % ARRAY_SIZE(who)];
		addr = random() % ADDRESSES;
		length = (1 + random() % LENGTHS) * LETTERS;
		memset(name, 'x', length);
		name[length] = '\0';
		half = now;
		if (q->ifindex) {
			model_ask(&half, ASKED_BY_LAN, q, addr, length);
			both = half;
		} else {
			model_ask(&half, ASKED_BY_PROCESS, q, addr, length);
			both = half;
			if (q->program.proc[0])
				model_ask(&both, ASKED_BY_PROGRAM, q, addr,
					  length);
		}
		left = random() % 16 ? -1 : random() % 16;
		if (!setjmp(killed)) {
			answer(q, addr, name);
			left = -1;
			now = both;
			if (agrees(&now))
				continue;
			check("lookup matches the model", false);
			break;
		}
		killings++;
		if (random() % 2)
			reconfigure();
		restart();
		for (k = 0; k < 3 && !agrees(outcomes[k]); k++)
			;
		check("killed: state before or after the update", k < 3);
		if (k == 3)
			break;
		if (outcomes[k] != &now)
			now = *outcomes[k];
	}
	check("some updates were interrupted", killings > steps / 100);
}

static void report(const char *what)
{
	static int before;

	printf("%s %s\n", failed > before ? "not ok" : "ok", what);
	before = failed;
}

int main(int argc, char **argv)
{
	who_asked();
	fair();
	sides();
	refused();
	flushed_all();
	report("[DOM-10] records of a source are kept regardless of the number of queries of others");
	pushed_out();
	report("[DOM-21] evicted records have no effect, the others are kept");
	at_random(argc > 1 ? atoi(argv[1]) : 20000);
	report("[DOM-20] lookups match a model across failures, restarts and flushes");
	return failed != 0;
}
