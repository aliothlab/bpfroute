// SPDX-License-Identifier: GPL-2.0-or-later
/* cache-check: what the relay's cache keeps, for how long, and what it gives
 * back; then random bytes, which must do no harm.
 */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include "../../src/cache.h"
#include "../../src/lib/compiler.h"

static int failed;
static __u8 q[65536], a[65536], got[65536];

static void check(const char *what, int ok)
{
	if (!ok) {
		failed++;
		printf("# FAIL %s\n", what);
	}
}

static size_t put16(__u8 *m, size_t at, unsigned int v)
{
	m[at] = v >> 8;
	m[at + 1] = v;
	return at + 2;
}

static size_t put32(__u8 *m, size_t at, __u32 v)
{
	at = put16(m, at, v >> 16);
	return put16(m, at, v);
}

static size_t put_name(__u8 *m, size_t at, const char *name)
{
	const char *dot;

	while (*name) {
		dot = strchr(name, '.');
		if (!dot)
			dot = name + strlen(name);
		m[at++] = dot - name;
		memcpy(m + at, name, dot - name);
		at += dot - name;
		name = *dot ? dot + 1 : dot;
	}
	m[at++] = 0;
	return at;
}

struct question {
	const char *name;
	unsigned int type;
	unsigned int edns; /* 0: none, else the size it takes */
	unsigned int options; /* bytes of options */
};

/* A query with the id 1, and where its question ends. */
static size_t query(__u8 *m, const struct question *what, size_t *end)
{
	size_t at = 12;

	memset(m, 0, 12);
	put16(m, 0, 1);
	m[2] = 1;
	m[5] = 1;
	at = put_name(m, at, what->name);
	at = put16(m, at, what->type);
	at = put16(m, at, 1);
	*end = at;
	if (what->edns) {
		m[11] = 1;
		m[at++] = 0;
		at = put16(m, at, 41);
		at = put16(m, at, what->edns);
		at = put32(m, at, 0);
		at = put16(m, at, what->options);
		memset(m + at, 7, what->options);
		at += what->options;
	}
	return at;
}

struct data {
	const __u8 *at;
	size_t len;
};

static size_t record(__u8 *m, size_t at, unsigned int type, __u32 ttl,
		     struct data data)
{
	at = put16(m, at, 0xc00c);
	at = put16(m, at, type);
	at = put16(m, at, 1);
	at = put32(m, at, ttl);
	at = put16(m, at, data.len);
	memcpy(m + at, data.at, data.len);
	return at + data.len;
}

static size_t soa(__u8 *m, size_t at, __u32 ttl, __u32 minimum)
{
	__u8 data[22] = {};

	put32(data, 18, minimum);
	return record(m, at, 6, ttl, (struct data){ data, sizeof(data) });
}

struct sections {
	unsigned int rcode;
	int nan;
	const __u32 *ttls; /* of the records in the first */
	int soa_ttl; /* -1: no SOA in the second */
	__u32 soa_min;
};

/* the answer to the query in q */
static size_t answer(__u8 *m, size_t end, const struct sections *s)
{
	static const __u8 ip[4] = { 192, 0, 2, 1 };
	size_t at = end;
	int i;

	memcpy(m, q, end);
	m[2] = 0x81;
	m[3] = 0x80 | s->rcode;
	put16(m, 6, s->nan);
	put16(m, 8, s->soa_ttl >= 0);
	put16(m, 10, 0);
	for (i = 0; i < s->nan; i++)
		at = record(m, at, 1, s->ttls[i], (struct data){ ip, 4 });
	if (s->soa_ttl >= 0)
		at = soa(m, at, s->soa_ttl, s->soa_min);
	return at;
}

static __u32 ttl_at(const __u8 *m, size_t rr)
{
	return (__u32)m[rr + 6] << 24 | m[rr + 7] << 16 | m[rr + 8] << 8 |
	       m[rr + 9];
}

struct asked {
	size_t n, end;
	struct cache_key key;
};

static struct asked ask(const char *name, unsigned int type, unsigned int edns)
{
	struct asked k = {};

	k.n = query(q, &(struct question){ name, type, edns, 0 }, &k.end);
	cache_key(&k.key, q, k.n, k.end);
	return k;
}

static size_t get(const struct asked *k, time_t now)
{
	return cache_get(&k->key, q, now, got);
}

/* want: for how long it is kept */
static void kept(const char *what, const struct sections *s, int want)
{
	struct asked k = ask(what, 1, 0);
	size_t n = answer(a, k.end, s);

	cache_put(&k.key, a, n, 1000);
	check(what, (get(&k, 1000) != 0) == (want > 0));
	if (want > 0) {
		check(what, get(&k, 1000 + want - 1) != 0);
		check(what, get(&k, 1000 + want) == 0);
	}
}

static bool has_key(const struct question *what, size_t more)
{
	struct cache_key key = {};
	size_t end, n = query(q, what, &end);

	cache_key(&key, q, n + more, end);
	return key.len;
}

static const __u32 one[] = { 60 }, three[] = { 60, 20, 300 };
static const struct sections address = { 0, 1, one, -1, 0 };

static void test_key(void)
{
	struct asked k = ask("www.Example.com", 1, 0), other;
	size_t n, len;

	check("a plain query has a key",
	      k.key.len == k.end - 12 && k.key.room == 512);
	check("nothing kept yet", !get(&k, 1000));
	n = answer(a, k.end, &address);
	cache_put(&k.key, a, n, 1000);

	k = ask("WWW.example.COM", 1, 0);
	put16(q, 0, 0x9999);
	len = get(&k, 1010);
	check("kept, whatever the case of the name", len == n);
	check("the id is the asker's", got[0] == 0x99 && got[1] == 0x99);
	check("the question is spelled as the asker spelled it",
	      !memcmp(got + 12, q + 12, k.key.len));
	check("the time to live has run down", ttl_at(got, k.end) == 50);
	check("kept until its time is up", get(&k, 1059) && !get(&k, 1060));
	check("and not after", !get(&k, 1010));

	cache_put(&k.key, a, n, 1000);
	k.key.of.out = 1;
	check("another outbound has its own", !get(&k, 1001));
	k.key.of = (struct cache_of){ .mark = 1 };
	check("another network has its own", !get(&k, 1001));
	k.key.of = (struct cache_of){ .to.ip.a[3] = htonl(1) };
	check("another resolver has its own", !get(&k, 1001));
	k.key.of = (struct cache_of){ .to = { .ip.a[3] = htonl(2),
					      .port = htons(53) },
				      .mark = 0x30064 };
	cache_put(&k.key, a, n, 1000);
	check("that of a network is found", get(&k, 1001) == n);
	other = ask("www.example.com", 28, 0);
	check("another type has its own", !get(&other, 1001));
	other = ask("www.example.com", 1, 1232);
	check("a query with EDNS has its own", !get(&other, 1001));
	other = ask("www.example.com", 1, 0);
	q[2] = 0;
	cache_key(&other.key, q, other.n, other.end);
	check("a query without recursion has its own", !get(&other, 1001));
	k = ask("www.example.com", 1, 0);
	check("the first is still there", get(&k, 1001));
	cache_clear();
	check("nothing after clearing", !get(&k, 1001));

	check("ANY has no key",
	      !has_key(&(struct question){ "any.example", 255, 0, 0 }, 0));
	check("a query with EDNS options has no key",
	      !has_key(&(struct question){ "cookie.example", 1, 1232, 12 }, 0));
	check("bytes after the question: no key",
	      !has_key(&(struct question){ "trailing.example", 1, 0, 0 }, 3));
	other = ask("status.example", 1, 0);
	q[2] |= 0x10;
	cache_key(&other.key, q, other.n, other.end);
	check("another opcode has no key", !other.key.len);
}

static void test_times(void)
{
	static const __u32 zero[] = { 0 }, huge[] = { 0x80000001 };
	static const struct {
		const char *name;
		struct sections sections;
		int want;
	} cases[] = {
		{ "three.example", { 0, 3, three, -1, 0 }, 20 },
		{ "nxdomain.example", { 3, 0, NULL, 300, 30 }, 30 },
		{ "nxdomain-short-soa.example", { 3, 0, NULL, 10, 30 }, 10 },
		{ "nodata.example", { 0, 0, NULL, 300, 45 }, 45 },
		{ "nxdomain-no-soa.example", { 3, 0, NULL, -1, 0 }, 0 },
		{ "nodata-no-soa.example", { 0, 0, NULL, -1, 0 }, 0 },
		{ "servfail.example", { 2, 0, NULL, 300, 30 }, 0 },
		{ "refused.example", { 5, 1, one, -1, 0 }, 0 },
		{ "ttl-zero.example", { 0, 1, zero, -1, 0 }, 0 },
		{ "ttl-top-bit.example", { 0, 1, huge, -1, 0 }, 0 },
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(cases); i++)
		kept(cases[i].name, &cases[i].sections, cases[i].want);
}

/* Whether the n bytes of a are kept for k. */
static bool keeps(const struct asked *k, size_t n)
{
	cache_put(&k->key, a, n, 1000);
	return get(k, 1000);
}

static void test_damaged(void)
{
	struct asked k = ask("truncated.example", 1, 0);
	size_t n = answer(a, k.end, &address);

	a[2] |= 2;
	check("a truncated answer is not kept", !keeps(&k, n));
	a[2] &= ~2;
	a[2] &= ~0x80;
	check("a query is no answer", !keeps(&k, n));
	a[2] |= 0x80;
	a[13] ^= 1;
	check("an answer to another question is not kept", !keeps(&k, n));
	a[13] ^= 1;
	check("bytes after the last record: not kept", !keeps(&k, n + 1));
	check("a record cut short: not kept", !keeps(&k, n - 1));
	put16(a, 6, 2);
	check("fewer records than counted: not kept", !keeps(&k, n));
	put16(a, 6, 1);
	check("the same answer as it should be: kept", keeps(&k, n));
}

/* an answer larger than the asker takes is not given to it */
static void test_size(void)
{
	static __u32 many[40];
	struct asked k = ask("big.example", 1, 4096);
	size_t n, i;

	for (i = 0; i < ARRAY_SIZE(many); i++)
		many[i] = 60;
	n = answer(a, k.end, &(struct sections){ 0, 40, many, -1, 0 });
	cache_put(&k.key, a, n, 1000);
	check("600 bytes for who takes 4096", get(&k, 1000) == n && n > 600);
	k = ask("big.example", 1, 600);
	check("not for who takes 600", !get(&k, 1000));
	a[0] = 0;
	memset(a + n, 0, sizeof(a) - n);
	k = ask("huge.example", 1, 4096);
	check("more than the cache takes: not kept",
	      !keeps(&k, CACHE_ANSWER + 1));
}

/* room for four: the one not asked for longest goes */
static void test_room(void)
{
	struct asked k, first;
	char name[32];
	size_t n, i;

	cache_clear();
	for (i = 0; i < 5; i++) {
		if (i == 4) {
			first = ask("n0.example", 1, 0);
			check("n0 before the fifth", get(&first, 1001));
		}
		snprintf(name, sizeof(name), "n%zu.example", i);
		k = ask(name, 1, 0);
		n = answer(a, k.end, &address);
		cache_put(&k.key, a, n, 1000 + i);
	}
	k = ask("n1.example", 1, 0);
	check("the least recently used went", !get(&k, 1005));
	for (i = 0; i < 5; i++) {
		if (i == 1)
			continue;
		snprintf(name, sizeof(name), "n%zu.example", i);
		k = ask(name, 1, 0);
		check(name, get(&k, 1005) != 0);
	}
	k = ask("n2.example", 1, 0);
	n = answer(a, k.end, &(struct sections){ 0, 3, three, -1, 0 });
	cache_put(&k.key, a, n, 1005);
	check("a newer answer takes the older one's place",
	      get(&k, 1024) == n && !get(&k, 1025));
}

static void test_random(void)
{
	struct asked k;
	size_t n, i, len;
	int round;

	srandom(1);
	for (round = 0; round < 200000; round++) {
		k = ask("fuzz.example", 1, round & 1 ? 1232 : 0);
		n = answer(a, k.end,
			   &(struct sections){ 0, 2, three, round & 2 ? 60 : -1,
					       30 });
		for (i = random() % 6; i; i--)
			a[random() % n] = random();
		len = random() % 8 ? n : (size_t)(random() % (n + 40));
		k.key.of.out = random() % 3;
		cache_put(&k.key, a, len, 1000);
		for (i = random() % 6; i; i--)
			q[random() % k.n] = random();
		cache_key(&k.key, q,
			  random() % 4 ? k.n : (size_t)(random() % 80), k.end);
		k.key.of.out = random() % 3;
		if (k.key.len)
			get(&k, 1000 + random() % 100);
	}
}

int main(void)
{
	cache_init(4);
	test_key();
	test_times();
	test_damaged();
	test_size();
	test_room();
	test_random();
	printf("%s [CACHE-07] what the relay keeps of answers\n",
	       failed ? "not ok" : "ok");
	return failed != 0;
}
