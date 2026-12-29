// SPDX-License-Identifier: GPL-2.0-or-later
/* upstream-check: which message is the answer to a question, and which resolvers
 * have a cache of their own.
 */
#include "../../src/upstream.c"
#include "../../src/lib/compiler.h"
#include <stdio.h>

static const struct conf given;
const struct conf *conf = &given;
static int failed;
static __u8 m[512];

static void check(const char *what, bool ok)
{
	if (!ok) {
		failed++;
		printf("# FAIL %s\n", what);
	}
}

static size_t bytes(size_t at, const void *data, size_t n)
{
	memcpy(m + at, data, n);
	return at + n;
}

/* a query with one question for the name of labels that were put at 12 */
static size_t ends(size_t at)
{
	static const __u8 tail[] = { 0, 0, 1, 0, 1 };
	static const __u8 head[] = { 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };

	bytes(0, head, sizeof(head));
	return bytes(at, tail, sizeof(tail));
}

static void test_accepted(void)
{
	struct question q = { .asked = { 0x12, 0x34 },
			      .name = "www.example.com",
			      .type = { 0, 1, 0, 1 } };
	size_t n = ends(bytes(12, "\3www\7example\3com", 16));

	check("a query is no answer", !answers_to(&q, m, n));
	m[2] |= 0x80;
	check("the question comes back with its ID", answers_to(&q, m, n));
	m[13] = 'W';
	check("in other letters", answers_to(&q, m, n));
	m[1]++;
	check("another ID", !answers_to(&q, m, n));
	m[1]--;
	m[14] = 'x';
	check("another name", !answers_to(&q, m, n));
	m[14] = 'w';
	m[n - 3] = 28;
	check("another type", !answers_to(&q, m, n));
	m[n - 3] = 1;
	m[n - 1] = 3;
	check("another class", !answers_to(&q, m, n));
	m[n - 1] = 1;
	m[5] = 0;
	check("no question and no failure", !answers_to(&q, m, 12));
	m[3] = 1;
	check("no question, but the server could not read it",
	      answers_to(&q, m, 12));
	check("less than a header", !answers_to(&q, m, 11));
}

static void test_own_caches(void)
{
	static const struct {
		const char *ip;
		bool own;
	} t[] = {
		{ "127.0.0.53", true },
		{ "127.0.0.1", true },
		{ "127.255.255.255", true },
		{ "::1", true },
		{ "126.255.255.255", false },
		{ "128.0.0.0", false },
		{ "192.168.0.1", false },
		{ "1.1.1.1", false },
		{ "::", false },
		{ "::2", false },
		{ "fd00::1", false },
		{ "2606:4700:4700::1111", false },
	};
	struct ip ip;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(t); i++) {
		ip = (struct ip){ .a[2] = MAPPED };
		if (!inet_pton(AF_INET, t[i].ip, &ip.a[3]))
			inet_pton(AF_INET6, t[i].ip, &ip);
		check(t[i].ip, on_this_host(&ip) == t[i].own);
	}
}

static bool report(const char *what)
{
	bool ok = !failed;

	printf("%s %s\n", ok ? "ok" : "not ok", what);
	failed = 0;
	return ok;
}

int main(void)
{
	bool ok = true;

	test_accepted();
	ok &= report("[DNS-30] which message is the answer");
	test_own_caches();
	ok &= report("[CACHE-08] which resolvers have a cache of their own");
	return !ok;
}
