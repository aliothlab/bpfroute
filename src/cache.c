// SPDX-License-Identifier: GPL-2.0-or-later
/* The answers that the relay keeps: which may be kept, for how long, and how
 * one is given to another query. What they say is not looked at here.
 */
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include "cache.h"
#include "vcalloc.h"

#define TYPE_SOA 6
#define TYPE_OPT 41
#define TYPE_TKEY 249
#define NXDOMAIN 3

enum {
	ASKS_RECURSION = 1,
	ASKS_UNCHECKED = 2,
	ASKS_AUTHENTIC = 4,
	HAS_EDNS = 8,
	ASKS_DNSSEC = 16
};

struct entry {
	__u8 *data;
	__u32 hash;
	__u16 key_len;
	__u16 len;
	__u8 out;
	__u8 flags;
	time_t born;
	time_t dies;
	int chain;
	int newer;
	int older;
};

struct ttls {
	__u32 least;
	bool soa;
};

/* the entry of number 0 stands for none */
static struct entry *entries;
static int *slots;
static unsigned int mask;
static int newest;
static int oldest;
static int spare;
static int untouched;
static int last;
static __u32 seed;

static __u32 hash_of(__u8 out, __u8 flags, const __u8 *key, size_t key_len)
{
	__u32 h = seed;
	size_t i;

	h = (h ^ out) * 16777619u;
	h = (h ^ flags) * 16777619u;
	for (i = 0; i < key_len; i++)
		h = (h ^ key[i]) * 16777619u;
	return h ^ h >> 15;
}

static void unlist(int i)
{
	struct entry *e = &entries[i];

	if (e->newer)
		entries[e->newer].older = e->older;
	else
		newest = e->older;
	if (e->older)
		entries[e->older].newer = e->newer;
	else
		oldest = e->newer;
}

static void list_first(int i)
{
	struct entry *e = &entries[i];

	e->newer = 0;
	e->older = newest;
	if (newest)
		entries[newest].newer = i;
	else
		oldest = i;
	newest = i;
}

static void drop(int i)
{
	struct entry *e = &entries[i];
	int *at = &slots[e->hash & mask];

	while (*at != i)
		at = &entries[*at].chain;
	*at = e->chain;
	unlist(i);
	free(e->data);
	e->data = NULL;
	e->chain = spare;
	spare = i;
}

static int find(__u8 out, __u8 flags, const __u8 *key, size_t key_len,
		__u32 hash)
{
	const struct entry *e;
	int i;

	for (i = slots[hash & mask]; i; i = e->chain) {
		e = &entries[i];
		if (e->hash == hash && e->out == out && e->flags == flags &&
		    e->key_len == key_len && !memcmp(e->data, key, key_len))
			return i;
	}
	return 0;
}

void cache_clear(void)
{
	while (newest)
		drop(newest);
}

void cache_init(unsigned int answers)
{
	for (mask = 15; mask < answers * 2; mask = mask * 2 + 1)
		;
	entries = vcalloc((size_t)answers + 1, sizeof(*entries));
	slots = vcalloc((size_t)mask + 1, sizeof(*slots));
	if (!entries || !slots || getrandom(&seed, sizeof(seed), 0) < 0)
		abort();
	untouched = 1;
	last = (int)answers;
}

/* a number whose entry holds nothing, the lowest that was never used last */
static int unused(void)
{
	int at;

	if (!spare && untouched <= last)
		return untouched++;
	if (!spare)
		drop(oldest);
	at = spare;
	spare = entries[at].chain;
	return at;
}

static __u8 lower(__u8 c)
{
	return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}

static unsigned int be16(const __u8 *m)
{
	return m[0] << 8 | m[1];
}

static __u32 be32(const __u8 *m)
{
	return (__u32)m[0] << 24 | m[1] << 16 | m[2] << 8 | m[3];
}

/* The key of a query that asks one question in the plain way, with nothing
 * after it but an OPT record without options; 0 for any other. end is where
 * its question ends. room: the largest answer its sender takes.
 */
size_t cache_key(const __u8 *q, size_t n, size_t end, __u8 *key, __u8 *flags,
		 size_t *room)
{
	size_t key_len, i;
	unsigned int type;

	if (end < 12 + 5 || end > n || end - 12 > CACHE_KEY)
		return 0;
	if (q[2] & 0xfa || be16(q + 4) != 1 || be16(q + 6) || be16(q + 8) ||
	    be16(q + 10) > 1)
		return 0;
	type = be16(q + end - 4);
	if (type == TYPE_OPT || type >= TYPE_TKEY)
		return 0;
	*flags = (q[2] & 1 ? ASKS_RECURSION : 0) |
		 (q[3] & 0x10 ? ASKS_UNCHECKED : 0) |
		 (q[3] & 0x20 ? ASKS_AUTHENTIC : 0);
	*room = 512;
	if (be16(q + 10)) {
		if (n != end + 11 || q[end] || be16(q + end + 1) != TYPE_OPT ||
		    be16(q + end + 9))
			return 0;
		*flags |= HAS_EDNS | (q[end + 7] & 0x80 ? ASKS_DNSSEC : 0);
		if (be16(q + end + 3) > *room)
			*room = be16(q + end + 3);
	} else if (n != end) {
		return 0;
	}
	key_len = end - 12;
	for (i = 0; i < key_len - 4; i++)
		key[i] = lower(q[12 + i]);
	memcpy(key + i, q + 12 + i, 4);
	return key_len;
}

static size_t skip_name(const __u8 *m, size_t n, size_t at)
{
	while (at < n) {
		if (!m[at])
			return at + 1;
		if ((m[at] & 0xc0) == 0xc0)
			return at + 2;
		at += 1 + m[at];
	}
	return n + 1;
}

/* Every record after the question: the least time to live among them, an SOA
 * of the authority section with its minimum counted in; each time to live is
 * taken down by age. False when the records are not exactly what the message
 * holds.
 */
static bool walk(__u8 *m, size_t n, size_t at, __u32 age, struct ttls *t)
{
	unsigned int answers = be16(m + 6), authority = be16(m + 8);
	unsigned int count = answers + authority + be16(m + 10), i, type, len;
	__u32 ttl;

	t->least = 0x7fffffff;
	t->soa = false;
	for (i = 0; i < count; i++) {
		at = skip_name(m, n, at);
		if (at + 10 > n)
			return false;
		type = be16(m + at);
		ttl = be32(m + at + 4);
		len = be16(m + at + 8);
		if (at + 10 + len > n)
			return false;
		if (type == TYPE_OPT) {
			if (i < answers + authority)
				return false;
			at += 10 + len;
			continue;
		}
		if (ttl & 0x80000000)
			ttl = 0;
		if (type == TYPE_SOA && i >= answers &&
		    i < answers + authority) {
			if (len < 22)
				return false;
			t->soa = true;
			if (be32(m + at + 10 + len - 4) < t->least)
				t->least = be32(m + at + 10 + len - 4);
		}
		if (ttl < t->least)
			t->least = ttl;
		ttl = ttl > age ? ttl - age : 0;
		m[at + 4] = ttl >> 24;
		m[at + 5] = ttl >> 16;
		m[at + 6] = ttl >> 8;
		m[at + 7] = ttl;
		at += 10 + len;
	}
	return at == n;
}

/* The answer kept for the query q, with q's id and q's spelling of the name,
 * written to answer, which may be where q is; 0 when there is none.
 */
size_t cache_get(__u8 out, const __u8 *key, size_t key_len, __u8 flags,
		 size_t room, const __u8 *q, time_t now, __u8 *answer)
{
	__u8 asked[2 + CACHE_KEY];
	struct entry *e;
	struct ttls t;
	int i;

	if (!entries || key_len > CACHE_KEY)
		return 0;
	i = find(out, flags, key, key_len, hash_of(out, flags, key, key_len));
	if (!i)
		return 0;
	e = &entries[i];
	if (now < e->born || now >= e->dies) {
		drop(i);
		return 0;
	}
	if (e->len > room)
		return 0;
	memcpy(asked, q, 2);
	memcpy(asked + 2, q + 12, key_len);
	memcpy(answer, e->data + key_len, e->len);
	memcpy(answer, asked, 2);
	memcpy(answer + 12, asked + 2, key_len);
	walk(answer, e->len, 12 + key_len, now - e->born, &t);
	unlist(i);
	list_first(i);
	return e->len;
}

void cache_put(__u8 out, const __u8 *key, size_t key_len, __u8 flags,
	       const __u8 *answer, size_t n, time_t now)
{
	__u8 copy[CACHE_ANSWER];
	unsigned int rcode;
	struct entry *e;
	struct ttls t;
	__u8 *data;
	__u32 hash;
	size_t i;
	int at;

	if (!entries || key_len < 5 || key_len > CACHE_KEY ||
	    n < 12 + key_len || n > CACHE_ANSWER)
		return;
	rcode = answer[3] & 0x0f;
	if ((answer[2] & 0xfa) != 0x80 || (rcode && rcode != NXDOMAIN) ||
	    be16(answer + 4) != 1)
		return;
	for (i = 0; i < key_len - 4; i++)
		if (lower(answer[12 + i]) != key[i])
			return;
	if (memcmp(answer + 12 + i, key + i, 4))
		return;
	memcpy(copy, answer, n);
	if (!walk(copy, n, 12 + key_len, 0, &t) || !t.least)
		return;
	if ((rcode == NXDOMAIN || !be16(answer + 6)) && !t.soa)
		return;

	hash = hash_of(out, flags, key, key_len);
	at = find(out, flags, key, key_len, hash);
	if (at)
		drop(at);
	data = malloc(key_len + n);
	if (!data)
		return;
	memcpy(data, key, key_len);
	memcpy(data + key_len, answer, n);
	at = unused();
	e = &entries[at];
	e->data = data;
	e->hash = hash;
	e->key_len = key_len;
	e->len = n;
	e->out = out;
	e->flags = flags;
	e->born = now;
	e->dies = now + t.least;
	e->chain = slots[hash & mask];
	slots[hash & mask] = at;
	list_first(at);
}
