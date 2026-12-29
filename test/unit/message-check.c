// SPDX-License-Identifier: GPL-2.0-or-later
/* message-check: what is read in a DNS message; then random bytes, which must do
 * no harm.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../src/address.h"
#include "../../src/message.h"

#define IPS 64
#define HTTPS 65

static int failed;
static __u8 m[65536];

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

static size_t label(size_t at, char c, int n)
{
	m[at++] = n;
	memset(m + at, c, n);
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

static size_t record_at(size_t at, int type, int class, const void *data, int n)
{
	__u8 rr[] = { 0xc0, 12, 0, type, 0, class, 0, 0, 0, 60, 0, n };

	m[7]++;
	return bytes(bytes(at, rr, sizeof(rr)), data, n);
}

static void test_questions(void)
{
	char name[DNS_NAME];
	size_t n, i;

	n = ends(bytes(12, "\3WwW\7eXample\3CoM", 16));
	check("a name is read in lower case, without its final dot",
	      message_question(m, n, name) == n &&
		      !strcmp(name, "www.example.com"));
	check("bytes after the question do not matter",
	      message_question(m, n + 9, name) == n);
	for (i = 0; i < n; i++)
		if (message_question(m, i, name))
			break;
	check("cut anywhere it is no question", i == n);
	m[5] = 2;
	check("two questions are none", !message_question(m, n, name));
	m[5] = 0;
	check("no question", !message_question(m, n, name));
	n = ends(12);
	check("the root is a name",
	      message_question(m, n, name) == n && !name[0]);
	n = ends(bytes(12, "\3a.b\3com", 8));
	check("a dot inside a label matches no domain",
	      message_question(m, n, name) == n && !name[0]);
	n = ends(bytes(12, "\3a\0b\3com", 8));
	check("nor does a zero", message_question(m, n, name) == n && !name[0]);
	n = ends(bytes(12, "\xc0\x0c", 2));
	check("a pointer in a question is not followed",
	      !message_question(m, n, name));
	n = ends(label(label(label(label(12, 'a', 63), 'b', 63), 'c', 63), 'd',
		       61));
	check("253 characters are read",
	      message_question(m, n, name) == n && strlen(name) == 253);
	n = ends(label(label(label(label(12, 'a', 63), 'b', 63), 'c', 63), 'd',
		       63));
	check("more than a name can have is refused",
	      !message_question(m, n, name));
}

static void test_answers(void)
{
	static const __u8 v4[] = { 8, 8, 8, 8 },
			  v6[16] = { 0x20, 1, 0x48, 0x60 };
	struct ip ips[IPS];
	size_t n, q, i;
	bool sane = true;

	q = ends(bytes(12, "\3www\7example\3com", 16));
	n = record_at(q, 5, 1, "\xc0\x0c", 2);
	n = record_at(n, 1, 1, v4, 4);
	n = record_at(n, 28, 1, v6, 16);
	n = record_at(n, 1, 3, v4, 4);
	n = record_at(n, 1, 1, v6, 16);
	m[2] |= 0x80;
	check("of a CNAME, an A, an AAAA, one of another class and one of a wrong length, two are addresses",
	      message_addresses(m, n, ips, IPS) == 2 && is_v4(&ips[0]) &&
		      !memcmp(&ips[0].a[3], v4, 4) && !memcmp(&ips[1], v6, 16));
	for (i = 0; i < n; i++)
		sane &= message_addresses(m, i, ips, IPS) <= 2;
	check("cut anywhere it holds no more", sane);
	m[3] |= 3;
	check("a failure holds none", !message_addresses(m, n, ips, IPS));
	m[3] = 0;
	m[2] &= 0x7f;
	check("nor does a query", !message_addresses(m, n, ips, IPS));
	m[2] |= 0x80;
	m[12] = 0xc0;
	m[13] = 12;
	check("a name that points at itself ends",
	      message_addresses(m, n, ips, IPS) >= 0);
	n = ends(bytes(12, "\3www\7example\3com", 16));
	for (i = 0; i < 200; i++)
		n = record_at(n, 1, 1, v4, 4);
	m[2] |= 0x80;
	check("no more than there is room for",
	      message_addresses(m, n, ips, IPS) == IPS);
}

static void test_hints(void)
{
	static const __u8 v6[16] = { 0x20, 1, 0x48, 0x60 },
			  v4[] = { 9, 9, 9, 9 };
	static const __u8 data[] = {
		0, 1, 1, 'w', 0, /* priority, target */
		0, 1, 0, 3,   2,    'h', '3', /* alpn */
		0, 4, 0, 8,   8,    8,	 8,    8,    8, 8, 4, 4, /* ipv4hint */
		0, 6, 0, 16,  0x20, 1,	 0x48, 0x60, 0, 0, 0, 0,
		0, 0, 0, 0,   0,    0,	 0,    0, /* ipv6hint */
	};
	struct ip ips[IPS];
	size_t n, q, i, cut;
	bool sane = true;

	q = ends(bytes(12, "\3www\7example\3com", 16));
	m[q - 3] = HTTPS;
	n = record_at(q, HTTPS, 1, data, sizeof(data));
	m[2] |= 0x80;
	check("the hints of an HTTPS record are addresses",
	      message_addresses(m, n, ips, IPS) == 3 &&
		      !memcmp(&ips[0].a[3], "\10\10\10\10", 4) &&
		      !memcmp(&ips[1].a[3], "\10\10\4\4", 4) &&
		      is_v4(&ips[1]) && !memcmp(&ips[2], v6, 16));
	for (i = 0; i < n; i++)
		sane &= message_addresses(m, i, ips, IPS) == 0;
	check("cut anywhere it is no record", sane);
	for (cut = 0; cut < sizeof(data); cut++) {
		n = record_at(ends(bytes(12, "\3www\7example\3com", 16)), HTTPS,
			      1, data, cut);
		m[2] |= 0x80;
		sane &= message_addresses(m, n, ips, IPS) <= 2;
	}
	check("nor are hints that are cut", sane);
	q = ends(bytes(12, "\3www\7example\3com", 16));
	m[q - 3] = HTTPS;
	n = record_at(record_at(q, HTTPS, 1, data, 5), 1, 1, v4, 4);
	m[2] |= 0x80;
	m[7] = 1;
	m[11] = 1;
	check("the addresses beside it count",
	      message_addresses(m, n, ips, IPS) == 1 &&
		      !memcmp(&ips[0].a[3], v4, 4));
	m[q - 3] = 1;
	check("those beside another answer do not",
	      !message_addresses(m, n, ips, IPS));
}

static void test_refusals(void)
{
	size_t n = ends(bytes(12, "\3www\7example\3com", 16));

	m[11] = 1;
	n = message_refuse(m, n);
	check("a refusal is an answer with the question, code 5 and no record",
	      m[0] == 0x12 && m[1] == 0x34 && m[2] == 0x81 && m[3] == 0x85 &&
		      m[5] == 1 && !m[7] && !m[9] && !m[11] && n == 33);
}

static void test_noise(void)
{
	static const __u8 https[] = { 0, 1, 0, 0,  4, 0, 4, 8, 8, 8, 8,
				      0, 6, 0, 16, 1, 2, 3, 4, 5, 6, 7,
				      8, 9, 1, 2,  3, 4, 5, 6, 7 };
	static const __u8 v4[] = { 8, 8, 8, 8 };
	struct ip ips[IPS];
	char name[DNS_NAME];
	__u8 *exact;
	size_t n, len;
	int i, round;

	srandom(1);
	for (round = 0; round < 300000; round++) {
		n = ends(bytes(12, "\3www\7example\3com", 16));
		n = record_at(n, 1, 1, v4, 4);
		n = record_at(n, HTTPS, 1, https, sizeof(https));
		m[2] |= 0x80;
		for (i = random() % 6; i; i--)
			m[random() % n] = random();
		len = random() % 2 ? n : (size_t)(random() % (n + 1));
		/* a block of just this size, so that a byte too far shows */
		exact = malloc(len ? len : 1);
		if (!exact)
			abort();
		memcpy(exact, m, len);
		message_question(exact, len, name);
		message_addresses(exact, len, ips, IPS);
		free(exact);
	}
}

int main(void)
{
	test_questions();
	test_answers();
	test_hints();
	test_refusals();
	test_noise();
	printf("%s [DNS-30] what is read in a DNS message\n",
	       failed ? "not ok" : "ok");
	return failed;
}
