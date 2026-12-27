// SPDX-License-Identifier: GPL-2.0-or-later
/* cache-check: what the relay's cache keeps, for how long, and what it gives
 * back; then random bytes, which must do no harm.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../src/cache.h"

static int failed;
static __u8 q[65536], a[65536], got[65536], key[CACHE_KEY];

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

/* a query; edns: 0 none, else the size it takes, options: bytes of options */
static size_t query(__u8 *m, unsigned int id, const char *name,
		    unsigned int type, unsigned int edns, unsigned int options,
		    size_t *end)
{
	size_t at = 12;

	memset(m, 0, 12);
	put16(m, 0, id);
	m[2] = 1;
	m[5] = 1;
	at = put_name(m, at, name);
	at = put16(m, at, type);
	at = put16(m, at, 1);
	*end = at;
	if (edns) {
		m[11] = 1;
		m[at++] = 0;
		at = put16(m, at, 41);
		at = put16(m, at, edns);
		at = put32(m, at, 0);
		at = put16(m, at, options);
		memset(m + at, 7, options);
		at += options;
	}
	return at;
}

static size_t record(__u8 *m, size_t at, unsigned int type, __u32 ttl,
		     const __u8 *data, size_t len)
{
	at = put16(m, at, 0xc00c);
	at = put16(m, at, type);
	at = put16(m, at, 1);
	at = put32(m, at, ttl);
	at = put16(m, at, len);
	memcpy(m + at, data, len);
	return at + len;
}

static size_t soa(__u8 *m, size_t at, __u32 ttl, __u32 minimum)
{
	__u8 data[22] = {};

	put32(data, 18, minimum);
	return record(m, at, 6, ttl, data, sizeof(data));
}

/* the answer to the query in q: flags, then per section the records' TTLs */
static size_t answer(__u8 *m, size_t end, unsigned int rcode, int nan,
		     const __u32 *ttls, int soa_ttl, __u32 soa_min)
{
	static const __u8 ip[4] = { 192, 0, 2, 1 };
	size_t at = end;
	int i;

	memcpy(m, q, end);
	m[2] = 0x81;
	m[3] = 0x80 | rcode;
	put16(m, 6, nan);
	put16(m, 8, soa_ttl >= 0);
	put16(m, 10, 0);
	for (i = 0; i < nan; i++)
		at = record(m, at, 1, ttls[i], ip, 4);
	if (soa_ttl >= 0)
		at = soa(m, at, soa_ttl, soa_min);
	return at;
}

static __u32 ttl_at(const __u8 *m, size_t rr)
{
	return (__u32)m[rr + 6] << 24 | m[rr + 7] << 16 | m[rr + 8] << 8 |
	       m[rr + 9];
}

struct asked {
	size_t n, end, key_len, room;
	__u8 flags;
};

static struct asked ask(unsigned int id, const char *name, unsigned int type,
			unsigned int edns)
{
	struct asked k;

	k.n = query(q, id, name, type, edns, 0, &k.end);
	k.key_len = cache_key(q, k.n, k.end, key, &k.flags, &k.room);
	return k;
}

static size_t get(const struct asked *k, __u8 out, time_t now)
{
	return cache_get(out, key, k->key_len, k->flags, k->room, q, now, got);
}

static void kept(const char *what, unsigned int rcode, int nan,
		 const __u32 *ttls, int soa_ttl, __u32 soa_min, int want)
{
	struct asked k = ask(1, what, 1, 0);
	size_t n = answer(a, k.end, rcode, nan, ttls, soa_ttl, soa_min);

	cache_put(0, key, k.key_len, k.flags, a, n, 1000);
	check(what, (get(&k, 0, 1000) != 0) == (want > 0));
	if (want > 0) {
		check(what, get(&k, 0, 1000 + want - 1) != 0);
		check(what, get(&k, 0, 1000 + want) == 0);
	}
}

int main(void)
{
	static const __u32 one[] = { 60 }, three[] = { 60, 20, 300 };
	static const __u32 zero[] = { 0 }, huge[] = { 0x80000001 };
	struct asked k, other;
	size_t n, i, len;
	char name[32];
	int round;

	cache_init(4);

	k = ask(0x1234, "www.Example.com", 1, 0);
	check("a plain query has a key",
	      k.key_len == k.end - 12 && k.room == 512);
	check("nothing kept yet", !get(&k, 0, 1000));
	n = answer(a, k.end, 0, 1, one, -1, 0);
	cache_put(0, key, k.key_len, k.flags, a, n, 1000);

	k = ask(0x9999, "WWW.example.COM", 1, 0);
	len = get(&k, 0, 1010);
	check("kept, whatever the case of the name", len == n);
	check("the id is the asker's", got[0] == 0x99 && got[1] == 0x99);
	check("the question is spelled as the asker spelled it",
	      !memcmp(got + 12, q + 12, k.key_len));
	check("the time to live has run down", ttl_at(got, k.end) == 50);
	check("kept until its time is up",
	      get(&k, 0, 1059) && !get(&k, 0, 1060));
	check("and not after", !get(&k, 0, 1010));

	cache_put(0, key, k.key_len, k.flags, a, n, 1000);
	check("another outbound has its own", !get(&k, 1, 1001));
	other = ask(1, "www.example.com", 28, 0);
	check("another type has its own", !get(&other, 0, 1001));
	other = ask(1, "www.example.com", 1, 1232);
	check("a query with EDNS has its own", !get(&other, 0, 1001));
	other = ask(1, "www.example.com", 1, 0);
	q[2] = 0;
	other.key_len = cache_key(q, other.n, other.end, key, &other.flags,
				  &other.room);
	check("a query without recursion has its own", !get(&other, 0, 1001));
	k = ask(1, "www.example.com", 1, 0);
	check("the first is still there", get(&k, 0, 1001));
	cache_clear();
	check("nothing after clearing", !get(&k, 0, 1001));

	kept("three.example", 0, 3, three, -1, 0, 20);
	kept("nxdomain.example", 3, 0, NULL, 300, 30, 30);
	kept("nxdomain-short-soa.example", 3, 0, NULL, 10, 30, 10);
	kept("nodata.example", 0, 0, NULL, 300, 45, 45);
	kept("nxdomain-no-soa.example", 3, 0, NULL, -1, 0, 0);
	kept("nodata-no-soa.example", 0, 0, NULL, -1, 0, 0);
	kept("servfail.example", 2, 0, NULL, 300, 30, 0);
	kept("refused.example", 5, 1, one, -1, 0, 0);
	kept("ttl-zero.example", 0, 1, zero, -1, 0, 0);
	kept("ttl-top-bit.example", 0, 1, huge, -1, 0, 0);

	k = ask(1, "truncated.example", 1, 0);
	n = answer(a, k.end, 0, 1, one, -1, 0);
	a[2] |= 2;
	cache_put(0, key, k.key_len, k.flags, a, n, 1000);
	check("a truncated answer is not kept", !get(&k, 0, 1000));
	a[2] &= ~2;
	a[2] &= ~0x80;
	cache_put(0, key, k.key_len, k.flags, a, n, 1000);
	check("a query is no answer", !get(&k, 0, 1000));
	a[2] |= 0x80;
	a[13] ^= 1;
	cache_put(0, key, k.key_len, k.flags, a, n, 1000);
	check("an answer to another question is not kept", !get(&k, 0, 1000));
	a[13] ^= 1;
	cache_put(0, key, k.key_len, k.flags, a, n + 1, 1000);
	check("bytes after the last record: not kept", !get(&k, 0, 1000));
	cache_put(0, key, k.key_len, k.flags, a, n - 1, 1000);
	check("a record cut short: not kept", !get(&k, 0, 1000));
	put16(a, 6, 2);
	cache_put(0, key, k.key_len, k.flags, a, n, 1000);
	check("fewer records than counted: not kept", !get(&k, 0, 1000));
	put16(a, 6, 1);
	cache_put(0, key, k.key_len, k.flags, a, n, 1000);
	check("the same answer as it should be: kept", get(&k, 0, 1000));

	k.n = query(q, 1, "any.example", 255, 0, 0, &k.end);
	check("ANY has no key",
	      !cache_key(q, k.n, k.end, key, &k.flags, &k.room));
	k.n = query(q, 1, "cookie.example", 1, 1232, 12, &k.end);
	check("a query with EDNS options has no key",
	      !cache_key(q, k.n, k.end, key, &k.flags, &k.room));
	k.n = query(q, 1, "status.example", 1, 0, 0, &k.end);
	q[2] |= 0x10;
	check("another opcode has no key",
	      !cache_key(q, k.n, k.end, key, &k.flags, &k.room));
	k.n = query(q, 1, "trailing.example", 1, 0, 0, &k.end);
	check("bytes after the question: no key",
	      !cache_key(q, k.n + 3, k.end, key, &k.flags, &k.room));

	/* an answer larger than the asker takes is not given to it */
	cache_clear();
	k = ask(1, "big.example", 1, 4096);
	{
		static __u32 many[40];

		for (i = 0; i < 40; i++)
			many[i] = 60;
		n = answer(a, k.end, 0, 40, many, -1, 0);
	}
	cache_put(0, key, k.key_len, k.flags, a, n, 1000);
	check("600 bytes for who takes 4096", get(&k, 0, 1000) == n && n > 600);
	k = ask(1, "big.example", 1, 600);
	check("not for who takes 600", !get(&k, 0, 1000));
	a[0] = 0;
	memset(a + n, 0, sizeof(a) - n);
	k = ask(1, "huge.example", 1, 4096);
	cache_put(0, key, k.key_len, k.flags, a, CACHE_ANSWER + 1, 1000);
	check("more than the cache takes: not kept", !get(&k, 0, 1000));

	/* room for four: the one not asked for longest goes */
	cache_clear();
	for (i = 0; i < 5; i++) {
		snprintf(name, sizeof(name), "n%zu.example", i);
		k = ask(1, name, 1, 0);
		n = answer(a, k.end, 0, 1, one, -1, 0);
		if (i == 4) {
			other = ask(1, "n0.example", 1, 0);
			check("n0 before the fifth", get(&other, 0, 1001));
			k = ask(1, name, 1, 0);
		}
		cache_put(0, key, k.key_len, k.flags, a, n, 1000 + i);
	}
	k = ask(1, "n1.example", 1, 0);
	check("the least recently used went", !get(&k, 0, 1005));
	for (i = 0; i < 5; i++) {
		if (i == 1)
			continue;
		snprintf(name, sizeof(name), "n%zu.example", i);
		k = ask(1, name, 1, 0);
		check(name, get(&k, 0, 1005) != 0);
	}
	k = ask(1, "n2.example", 1, 0);
	n = answer(a, k.end, 0, 3, three, -1, 0);
	cache_put(0, key, k.key_len, k.flags, a, n, 1005);
	check("a newer answer takes the older one's place",
	      get(&k, 0, 1024) == n && !get(&k, 0, 1025));

	srandom(1);
	for (round = 0; round < 200000; round++) {
		k = ask(round, "fuzz.example", 1, round & 1 ? 1232 : 0);
		n = answer(a, k.end, 0, 2, three, round & 2 ? 60 : -1, 30);
		for (i = random() % 6; i; i--)
			a[random() % n] = random();
		len = random() % 8 ? n : (size_t)(random() % (n + 40));
		cache_put(random() % 3, key, k.key_len, k.flags, a, len, 1000);
		for (i = random() % 6; i; i--)
			q[random() % k.n] = random();
		k.key_len = cache_key(
			q, random() % 4 ? k.n : (size_t)(random() % 80), k.end,
			key, &k.flags, &k.room);
		if (k.key_len)
			get(&k, random() % 3, 1000 + random() % 100);
	}

	printf("%s [CACHE-07] what the relay keeps of answers\n",
	       failed ? "not ok" : "ok");
	return failed != 0;
}
