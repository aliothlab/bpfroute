// SPDX-License-Identifier: GPL-2.0-only
/* records-check: who asked for what, against tables of this program's own in
 * place of the kernel's. It runs without privileges.
 */
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <bpf/bpf.h>
#include "../../src/publish.h"

#define PLACES 512

enum { DOMAINS, NAMES, FLUSHES };

static struct {
	struct domain_key key;
	struct known_domain known;
} table[PLACES];
static int nentries;
static struct asked_name places[PLACES];
static __u32 size, flushes;
static bool refuse;

/* how many writes are left until the daemon is killed, if at all */
static int left = -1;
static jmp_buf killed;

static void one_write(void)
{
	if (left >= 0 && !left--)
		longjmp(killed, 1);
}

static int find_key(const void *key)
{
	int i;

	for (i = 0; i < nentries &&
		    memcmp(&table[i].key, key, sizeof(struct domain_key));
	     i++)
		;
	return i;
}

bool publish_data(int fd, const void *key, const void *value, size_t len)
{
	int i;

	one_write();
	if (refuse)
		return false;
	if (fd == NAMES) {
		if (len != sizeof(*places) || *(const __u32 *)key >= size)
			abort();
		memcpy(&places[*(const __u32 *)key], value, len);
		return true;
	}
	i = find_key(key);
	if (len != sizeof(table->known))
		abort();
	if (i == (int)size)
		return false;
	if (i == nentries)
		memcpy(&table[nentries++].key, key, sizeof(table->key));
	memcpy(&table[i].known, value, len);
	return true;
}

bool published_data(int fd, const void *key, void *value, size_t len)
{
	int i;

	if (fd == NAMES) {
		if (*(const __u32 *)key >= size)
			return false;
		memcpy(value, &places[*(const __u32 *)key], len);
		return true;
	}
	i = find_key(key);
	if (i == nentries)
		return false;
	memcpy(value, &table[i].known, len);
	return true;
}

void unpublish(int fd, const void *key)
{
	int i = find_key(key);

	(void)fd;
	one_write();
	if (i < nentries)
		table[i] = table[--nentries];
}

static int fake_lookup(int fd, const void *key, void *value)
{
	(void)fd;
	(void)key;
	*(__u32 *)value = flushes;
	return 0;
}

static int fake_info(int fd, struct bpf_map_info *info, __u32 *len)
{
	(void)fd;
	(void)len;
	info->max_entries = size;
	return 0;
}

/* What a process has goes with it. */
static void *memory[32];

static void *fake_calloc(size_t n, size_t len)
{
	int i;

	for (i = 0; memory[i]; i++)
		;
	memory[i] = calloc(n, len);
	return memory[i];
}

static void fake_free(void *p)
{
	int i;

	for (i = 0; memory[i] != p; i++)
		;
	free(p);
	memory[i] = NULL;
}

#define bpf_map_lookup_elem fake_lookup
#define bpf_map_get_info_by_fd fake_info
#define calloc fake_calloc
#define free fake_free
#include "../../src/records.c"
#undef calloc
#undef free

struct conf conf;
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

bool log_allowed(struct ratelimit *limit)
{
	(void)limit;
	return false;
}

/* The configuration under test: the length of a name says what it meets. */
static __u64 meets[DNS_NAME];

__u64 conf_domain_bits(const struct conf *c, const char *name)
{
	(void)c;
	return meets[strlen(name)];
}

static void configure(__u64 factor, __u64 must)
{
	int i;

	for (i = 0; i < DNS_NAME; i++)
		meets[i] = i * factor;
	conf.must = must;
}

/* The daemon starts, with a configuration of its own. */
static void start(void)
{
	size_t i;

	for (i = 0; i < sizeof(memory) / sizeof(*memory); i++) {
		free(memory[i]);
		memory[i] = NULL;
	}
	nentries = 0;
	last = 0;
	records_init(DOMAINS, NAMES, FLUSHES);
}

static void reset(__u32 n)
{
	size = n;
	memset(places, 0, sizeof(places));
	configure(1, 0);
	start();
}

static struct dns_query_src process(__u64 pid, __u64 cgroup, const char *proc)
{
	struct dns_query_src q = { .noted.source = pid,
				   .program.cgroup = cgroup };

	strcpy(q.program.proc, proc);
	return q;
}

static struct dns_query_src lan_host(__u64 mac)
{
	return (struct dns_query_src){ .noted.source = mac, .ifindex = 3 };
}

static struct ip address(__u32 addr)
{
	return (struct ip){ .a[3] = addr };
}

static bool answer(const struct dns_query_src *q, __u32 addr, const char *name)
{
	struct ip ip = address(addr);

	return records_put(q, &ip, name);
}

static struct domain_key key_by(int kind, const struct dns_query_src *q,
				__u32 addr)
{
	struct domain_key key = { .ip = address(addr), .kind = kind };

	if (kind == ASKED_BY_PROGRAM)
		key.who = q->program;
	else
		key.who.cgroup = q->noted.source;
	return key;
}

/* what the programs find, -1 for nothing */
static long long bits_of(int kind, const struct dns_query_src *q, __u32 addr)
{
	struct domain_key key = key_by(kind, q, addr);
	int i = find_key(&key);

	if (i == nentries || table[i].known.flushed != flushes)
		return -1;
	return table[i].known.bits;
}

#define BY(kind, q, addr) bits_of(ASKED_BY_##kind, q, addr)

static __u32 names_kept(void)
{
	__u32 i, n = 0;

	for (i = 0; i < size; i++)
		n += places[i].order != 0;
	return n;
}

static void who_asked(void)
{
	struct dns_query_src a = process(1, 10, "a"), b = process(2, 10, "a"),
			     c = process(3, 10, "c"), d = process(4, 11, "a"),
			     none = process(5, 10, ""), host = lan_host(1);

	reset(128);
	check("the first answer is no conflict", !answer(&a, 1, "x"));
	check("nor is the same again", !answer(&a, 1, "y"));
	check("another domain is", answer(&a, 1, "xy"));
	check("so it is when another process of the program asks",
	      answer(&b, 1, "x"));
	check("but not when another program does", !answer(&c, 1, "xyz"));
	check("each process has its own",
	      BY(PROCESS, &a, 1) == 2 && BY(PROCESS, &b, 1) == 1);
	check("the program has the last", BY(PROGRAM, &a, 1) == 1);
	check("another program has its own", BY(PROGRAM, &c, 1) == 3 &&
						     BY(PROGRAM, &d, 1) == -1 &&
						     BY(LAN, &host, 1) == -1);
	answer(&host, 1, "xyzw");
	check("a LAN host has its own, and is no process with its number",
	      BY(LAN, &host, 1) == 4 && BY(PROCESS, &a, 1) == 2);
	answer(&none, 1, "xyzw");
	check("without a file name there is no program",
	      BY(PROCESS, &none, 1) == 4 && BY(PROGRAM, &none, 1) == -1);
}

/* One asks for ever more; who asked for less than its share loses nothing. */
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
	check("whoever asks for less keeps everything", kept);
	check("what was answered last is there", latest);
	for (i = 3999, gone = false; i >= 100; i--) {
		gone |= BY(PROGRAM, &many, i) == -1;
		oldest &= gone == (BY(PROGRAM, &many, i) == -1);
	}
	check("the one with the most loses its oldest", gone && oldest);
	check("no more than has to", names_kept() > size - ROOM);
}

/* Somebody with any number of names against everybody else. */
static void sides(void)
{
	struct dns_query_src here = process(1, 10, "here"), other;
	struct dns_query_src there = lan_host(1);
	bool kept = true;
	__u32 i, j;

	reset(256);
	for (i = 0; i < 64; i++)
		answer(&here, i, "here");
	for (i = 100; i < 4000; i++) {
		other = lan_host(i);
		answer(&other, i, "x");
	}
	for (j = 0; j < 64; j++)
		kept &= BY(PROCESS, &here, j) == 4 &&
			BY(PROGRAM, &here, j) == 4;
	check("a LAN host with any number of MACs leaves this host its half",
	      kept);
	reset(256);
	for (i = 0; i < 128; i++)
		answer(&there, i, "there");
	for (i = 100; i < 4000; i++) {
		other = process(i, i, "other");
		answer(&other, i, "x");
	}
	for (j = 0; j < 128; j++)
		kept &= BY(LAN, &there, j) == 5;
	check("nor do this host's programs take the half of the LAN", kept);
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
	check("a write that fails leaves the rest right", right);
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
			 names_kept() == 1 && nentries == 1;
	}
	check("nothing is left of what was flushed", right);
	answer(&a, 1, "x");
	flushes++;
	start();
	check("nor does the next daemon take it up",
	      !names_kept() && !nentries);
}

/* The names with must that a program would find from this entry on, by length. */
static __u32 must_names(const struct domain_key *key,
			const struct known_domain *known)
{
	struct asked_name a;
	__u32 at, seen = 0;

	for (at = known->must; at; at = a.next) {
		if (!record_name(NAMES, key, at - 1, &a) ||
		    seen & 1u << strlen(a.name))
			return -1;
		seen |= 1u << strlen(a.name);
	}
	return seen;
}

/* so many that what comes before and what comes after are not pushed out at once */
static void apart(const struct dns_query_src *q, __u32 from)
{
	__u32 i;

	for (i = 0; i < ROOM; i++)
		answer(q, from + i, "xyzw");
}

/* Who is pushed out counts no longer, whoever stays does. */
static void pushed_out(void)
{
	static const char must1[] = "x", must2[] = "xy", plain[] = "xyzw";
	struct dns_query_src a = process(1, 10, "a"), b = process(1, 11, "b");
	struct domain_key key = key_by(ASKED_BY_PROCESS, &a, 1);
	__u32 i;

	reset(256);
	conf.must = 3;
	answer(&a, 1, must1);
	apart(&a, 2000);
	answer(&a, 1, plain);
	check("must stays under a later name", BY(PROCESS, &a, 1) == 5);
	for (i = 2; BY(PROCESS, &a, 1) == 5 && i < 1000; i++)
		answer(&a, i, plain);
	check("it goes, the later name stays", BY(PROCESS, &a, 1) == 4);
	for (; BY(PROCESS, &a, 1) == 4 && i < 1000; i++)
		answer(&a, i, plain);
	check("no name is left", BY(PROCESS, &a, 1) == -1);

	reset(256);
	conf.must = 3;
	answer(&a, 1, must1);
	apart(&a, 2000);
	answer(&a, 1, must2);
	answer(&a, 1, plain);
	check("both stay",
	      BY(PROCESS, &a, 1) == 7 &&
		      must_names(&key, &table[find_key(&key)].known) == 6);
	for (i = 2; BY(PROCESS, &a, 1) == 7 && i < 1000; i++)
		answer(&a, i, plain);
	check("one of the two stays",
	      BY(PROCESS, &a, 1) == 6 &&
		      must_names(&key, &table[find_key(&key)].known) == 4);

	reset(256);
	conf.must = 3;
	answer(&a, 1, must1);
	answer(&b, 1, plain);
	for (i = 2; BY(PROCESS, &a, 1) == 5 && i < 1000; i++)
		answer(&b, i, plain);
	check("the later name goes first, the one with must stays",
	      BY(PROCESS, &a, 1) == 1);
}

/* The plain way to say it: what was asked, one after the other. */
#define ASKS_MAX 4096
#define ADDRESSES 2
#define LENGTHS 9

struct model {
	int n;
	struct {
		struct domain_key key;
		int length;
	} asks[ASKS_MAX];
};

static const char letters[] = "xxxxxxxxxxxx";

static void model_ask(struct model *m, const struct domain_key *key, int length)
{
	int i;

	for (i = 0; i < m->n; i++) {
		if (m->asks[i].length == length &&
		    !memcmp(&m->asks[i].key, key, sizeof(*key))) {
			memmove(&m->asks[i], &m->asks[i + 1],
				(m->n - i - 1) * sizeof(m->asks[0]));
			m->n--;
			break;
		}
	}
	m->asks[m->n].key = *key;
	m->asks[m->n++].length = length;
}

/* Whether the tables are what follows from the asks, and nothing besides. */
static bool agrees(const struct model *m)
{
	__u32 all, stay;
	int i, j, k, keys = 0, latest;
	struct asked_name a;
	__u64 bits;

	if ((int)names_kept() != m->n)
		return false;
	for (i = 0; i < m->n; i++) {
		for (j = 0; j < i && memcmp(&m->asks[j].key, &m->asks[i].key,
					    sizeof(m->asks[0].key));
		     j++)
			;
		if (j < i)
			continue;
		keys++;
		bits = 0;
		all = 0;
		stay = 0;
		latest = 0;
		for (j = i; j < m->n; j++) {
			if (memcmp(&m->asks[j].key, &m->asks[i].key,
				   sizeof(m->asks[0].key)))
				continue;
			latest = m->asks[j].length;
			all |= 1u << latest;
			if (meets[latest] & conf.must)
				stay |= 1u << latest;
			bits |= meets[latest] & conf.must;
		}
		bits |= meets[latest];
		k = find_key(&m->asks[i].key);
		if (k == nentries || table[k].known.bits != bits ||
		    table[k].known.flushed != flushes ||
		    !record_name(NAMES, &m->asks[i].key, table[k].known.last,
				 &a) ||
		    (int)strlen(a.name) != latest ||
		    must_names(&m->asks[i].key, &table[k].known) != stay)
			return false;
		for (j = 0; j < (int)size; j++)
			if (record_name(NAMES, &m->asks[i].key, j, &a))
				all &= ~(1u << strlen(a.name));
		if (all)
			return false;
	}
	return keys == nentries;
}

/* Another configuration: which names meet what, and which of it stays. */
static void reconfigure(void)
{
	int i;

	for (i = 1; i <= LENGTHS; i++)
		meets[i] = random() & random() & 0xff;
	conf.must = random() & random() & 0xff;
}

/* It may be killed while it starts, any number of times. */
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
	static int step, length, killings, k;
	struct domain_key key;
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
		}
		q = &who[random() % (sizeof(who) / sizeof(*who))];
		addr = random() % ADDRESSES;
		length = 1 + random() % LENGTHS;
		half = now;
		if (q->ifindex) {
			key = key_by(ASKED_BY_LAN, q, addr);
			model_ask(&half, &key, length);
			both = half;
		} else {
			key = key_by(ASKED_BY_PROCESS, q, addr);
			model_ask(&half, &key, length);
			both = half;
			key = key_by(ASKED_BY_PROGRAM, q, addr);
			if (q->program.proc[0])
				model_ask(&both, &key, length);
		}
		left = random() % 16 ? -1 : random() % 8;
		if (!setjmp(killed)) {
			answer(q, addr, letters + sizeof(letters) - 1 - length);
			left = -1;
			now = both;
			if (agrees(&now))
				continue;
			check("what is found follows from what was asked",
			      false);
			break;
		}
		killings++;
		if (random() % 2)
			reconfigure();
		restart();
		for (k = 0; k < 3 && !agrees(outcomes[k]); k++)
			;
		check("killed: as before the question, or as after it", k < 3);
		if (k == 3)
			break;
		if (outcomes[k] != &now)
			now = *outcomes[k];
	}
	check("some of them were killed", killings > steps / 100);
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
	report("[DOM-10] an address stands for what its own asker was told, however much others ask");
	pushed_out();
	report("[DOM-21] what is pushed out counts no longer, the rest does");
	at_random(argc > 1 ? atoi(argv[1]) : 20000);
	report("[DOM-20] what is found follows from what was asked, whatever happens in between");
	return failed != 0;
}
