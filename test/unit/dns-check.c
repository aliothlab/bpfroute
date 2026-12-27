// SPDX-License-Identifier: GPL-2.0-or-later
/* dns-check: how the relay reads what comes from the network, and what it
 * takes for an answer.
 */
#include "../../src/dns.c"
#include <stdio.h>

struct conf conf;
static int failed;
static __u8 m[65536];

void loop_add(struct source *src)
{
	(void)src;
}

void loop_del(struct source *src)
{
	(void)src;
}

time_t now(void)
{
	return 0;
}

bool is_v4(const struct ip *ip)
{
	return !ip->a[0] && !ip->a[1] && ip->a[2] == MAPPED;
}

const char *ip_str(const struct ip *ip)
{
	(void)ip;
	return "";
}

const char *device_str(__u64 number)
{
	(void)number;
	return "";
}

const char *own_proc(void)
{
	return "bpfroute";
}

__u64 conf_domain_bits(const struct conf *c, const char *name)
{
	(void)c;
	return strlen(name);
}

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

static void questions(void)
{
	char name[DNS_NAME];
	size_t n, i;

	n = ends(bytes(12, "\3WwW\7eXample\3CoM", 16));
	check("a name is read in lower case, without its final dot",
	      question(m, n, name) == n && !strcmp(name, "www.example.com"));
	check("bytes after the question do not matter",
	      question(m, n + 9, name) == n);
	for (i = 0; i < n; i++)
		if (question(m, i, name))
			break;
	check("cut anywhere it is no question", i == n);
	m[5] = 2;
	check("two questions are none", !question(m, n, name));
	m[5] = 0;
	check("no question", !question(m, n, name));
	n = ends(12);
	check("the root is a name", question(m, n, name) == n && !name[0]);
	n = ends(bytes(12, "\3a.b\3com", 8));
	check("a dot inside a label matches no domain",
	      question(m, n, name) == n && !name[0]);
	n = ends(bytes(12, "\3a\0b\3com", 8));
	check("nor does a zero", question(m, n, name) == n && !name[0]);
	n = ends(bytes(12, "\xc0\x0c", 2));
	check("a pointer in a question is not followed", !question(m, n, name));
	n = ends(label(label(label(label(12, 'a', 63), 'b', 63), 'c', 63), 'd',
		       61));
	check("253 characters are read",
	      question(m, n, name) == n && strlen(name) == 253);
	n = ends(label(label(label(label(12, 'a', 63), 'b', 63), 'c', 63), 'd',
		       63));
	check("more than a name can have is refused", !question(m, n, name));
}

static void answers(void)
{
	static const __u8 v4[] = { 8, 8, 8, 8 },
			  v6[16] = { 0x20, 1, 0x48, 0x60 };
	struct ip ips[MAX_ANSWERS];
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
	      addresses(m, n, ips) == 2 && is_v4(&ips[0]) &&
		      !memcmp(&ips[0].a[3], v4, 4) && !memcmp(&ips[1], v6, 16));
	for (i = 0; i < n; i++)
		sane &= addresses(m, i, ips) <= 2;
	check("cut anywhere it holds no more", sane);
	m[3] |= 3;
	check("a failure holds none", !addresses(m, n, ips));
	m[3] = 0;
	m[2] &= 0x7f;
	check("nor does a query", !addresses(m, n, ips));
	m[2] |= 0x80;
	m[12] = 0xc0;
	m[13] = 12;
	check("a name that points at itself ends", addresses(m, n, ips) >= 0);
	q = n = ends(bytes(12, "\3www\7example\3com", 16));
	for (i = 0; i < 200; i++)
		n = record_at(n, 1, 1, v4, 4);
	m[2] |= 0x80;
	check("no more than there is room for",
	      addresses(m, n, ips) == MAX_ANSWERS);
}

static void hints(void)
{
	static const __u8 v6[16] = { 0x20, 1, 0x48, 0x60 },
			  v4[] = { 9, 9, 9, 9 };
	static const __u8 data[] = {
		0, 1, 1, 'w', 0,			/* priority, target */
		0, 1, 0, 3, 2, 'h', '3',		/* alpn */
		0, 4, 0, 8, 8, 8, 8, 8, 8, 8, 4, 4,	/* ipv4hint */
		0, 6, 0, 16, 0x20, 1, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0,					/* ipv6hint */
	};
	struct ip ips[MAX_ANSWERS];
	size_t n, q, i, cut;
	bool sane = true;

	q = ends(bytes(12, "\3www\7example\3com", 16));
	m[q - 3] = TYPE_HTTPS;
	n = record_at(q, TYPE_HTTPS, 1, data, sizeof(data));
	m[2] |= 0x80;
	check("the hints of an HTTPS record are addresses",
	      addresses(m, n, ips) == 3 &&
		      !memcmp(&ips[0].a[3], "\10\10\10\10", 4) &&
		      !memcmp(&ips[1].a[3], "\10\10\4\4", 4) &&
		      is_v4(&ips[1]) && !memcmp(&ips[2], v6, 16));
	for (i = 0; i < n; i++)
		sane &= addresses(m, i, ips) == 0;
	check("cut anywhere it is no record", sane);
	for (cut = 0; cut < sizeof(data); cut++) {
		n = record_at(ends(bytes(12, "\3www\7example\3com", 16)),
			      TYPE_HTTPS, 1, data, cut);
		m[2] |= 0x80;
		sane &= addresses(m, n, ips) <= 2;
	}
	check("nor are hints that are cut", sane);
	q = ends(bytes(12, "\3www\7example\3com", 16));
	m[q - 3] = TYPE_HTTPS;
	n = record_at(record_at(q, TYPE_HTTPS, 1, data, 5), 1, 1, v4, 4);
	m[2] |= 0x80;
	m[7] = m[11] = 1;
	check("the addresses beside it count",
	      addresses(m, n, ips) == 1 && !memcmp(&ips[0].a[3], v4, 4));
	m[q - 3] = TYPE_A;
	check("those beside another answer do not", !addresses(m, n, ips));
}

static void accepted(void)
{
	struct pending p = { .asked = { 0x12, 0x34 },
			     .name = "www.example.com",
			     .type = { 0, 1, 0, 1 } };
	size_t n = ends(bytes(12, "\3www\7example\3com", 16));

	memcpy(msg, m, n);
	check("a query is no answer", !answers_to(&p, n));
	msg[2] |= 0x80;
	check("the question comes back with its ID", answers_to(&p, n));
	msg[13] = 'W';
	check("in other letters", answers_to(&p, n));
	msg[1]++;
	check("another ID", !answers_to(&p, n));
	msg[1]--;
	msg[14] = 'x';
	check("another name", !answers_to(&p, n));
	msg[14] = 'w';
	msg[n - 3] = 28;
	check("another type", !answers_to(&p, n));
	msg[n - 3] = 1;
	msg[n - 1] = 3;
	check("another class", !answers_to(&p, n));
	msg[n - 1] = 1;
	msg[5] = 0;
	check("no question and no failure", !answers_to(&p, 12));
	msg[3] = 1;
	check("no question, but the server could not read it",
	      answers_to(&p, 12));
	check("less than a header", !answers_to(&p, 11));
}

static void refusals(void)
{
	size_t n = ends(bytes(12, "\3www\7example\3com", 16));

	m[11] = 1;
	n = refuse(m, n);
	check("a refusal is an answer with the question, code 5 and no record",
	      m[0] == 0x12 && m[1] == 0x34 && m[2] == 0x81 && m[3] == 0x85 &&
		      m[5] == 1 && !m[7] && !m[9] && !m[11] && n == 33);
}

static void worth(void)
{
	static const struct {
		const char *ip;
		bool global;
	} t[] = {
		{ "8.8.8.8", true },	      { "0.0.0.0", false },
		{ "10.0.0.1", false },	      { "11.0.0.0", true },
		{ "100.63.255.255", true },   { "100.64.0.0", false },
		{ "100.127.255.255", false }, { "100.128.0.0", true },
		{ "127.0.0.1", false },	      { "169.254.1.1", false },
		{ "172.15.255.255", true },   { "172.16.0.0", false },
		{ "172.31.255.255", false },  { "172.32.0.0", true },
		{ "192.168.0.1", false },     { "192.169.0.0", true },
		{ "223.255.255.255", true },  { "224.0.0.1", false },
		{ "255.255.255.255", false }, { "2001:4860::1", true },
		{ "3fff::", true },	      { "fd00::1", false },
		{ "fe80::1", false },	      { "::1", false },
		{ "ff02::1", false },
	};
	struct ip ip;
	size_t i;

	for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
		ip = (struct ip){ .a[2] = MAPPED };
		if (!inet_pton(AF_INET, t[i].ip, &ip.a[3]))
			inet_pton(AF_INET6, t[i].ip, &ip);
		check(t[i].ip, global_unicast(&ip) == t[i].global);
	}
}

static void own_caches(void)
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
	struct endpoint e;
	size_t i;

	for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
		e = (struct endpoint){ .ip.a[2] = MAPPED };
		if (!inet_pton(AF_INET, t[i].ip, &e.ip.a[3]))
			inet_pton(AF_INET6, t[i].ip, &e.ip);
		check(t[i].ip, caches_itself(&e) == t[i].own);
	}
}

/* what the monitor hears of n addresses that begin with the one at from */
static struct dns_note told(int n, int from)
{
	struct answer a = { .n = n, .name = "www.example.com" };
	struct dns_query_src query = {};
	struct dns_note note = {};
	struct ip client = {};
	int i, fds[2];

	for (i = 0; i < n; i++)
		a.ips[i] = (struct ip){ .a[2] = MAPPED,
					.a[3] = htonl(0x08080800 |
						      (from + i) % n) };
	if (pipe(fds))
		abort();
	notes_fd = fds[1];
	tell_monitor(&client, &query, &a);
	check("the monitor is told",
	      read(fds[0], &note, sizeof(note)) == sizeof(note));
	close(fds[0]);
	close(fds[1]);
	notes_fd = -1;
	return note;
}

static void turned_round(void)
{
	static const int sizes[] = { 0, 1, DNS_NOTE_IPS, DNS_NOTE_IPS + 1,
				     MAX_ANSWERS };
	struct dns_note first, note;
	int from, n;
	size_t i;

	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		n = sizes[i];
		first = told(n, 0);
		check("as many addresses as there are, up to six",
		      first.nips == (n < DNS_NOTE_IPS ? n : DNS_NOTE_IPS));
		for (from = 1; from < n; from++) {
			note = told(n, from);
			check("turned round, the monitor hears of the same",
			      !memcmp(&note, &first, sizeof(note)));
		}
	}
}

static void noise(void)
{
	static const __u8 https[] = { 0, 1, 0, 0,  4, 0, 4, 8, 8, 8, 8,
				      0, 6, 0, 16, 1, 2, 3, 4, 5, 6, 7,
				      8, 9, 1, 2,  3, 4, 5, 6, 7 };
	static const __u8 v4[] = { 8, 8, 8, 8 };
	struct pending p = { .asked = { 0x12, 0x34 }, .type = { 0, 1, 0, 1 } };
	struct ip ips[MAX_ANSWERS];
	char name[DNS_NAME];
	__u8 *exact;
	size_t n, len;
	int i, round;

	srandom(1);
	for (round = 0; round < 300000; round++) {
		n = ends(bytes(12, "\3www\7example\3com", 16));
		n = record_at(n, 1, 1, v4, 4);
		n = record_at(n, TYPE_HTTPS, 1, https, sizeof(https));
		m[2] |= 0x80;
		for (i = random() % 6; i; i--)
			m[random() % n] = random();
		len = random() % 2 ? n : (size_t)(random() % (n + 1));
		/* a block of just this size, so that a byte too far shows */
		exact = malloc(len ? len : 1);
		if (!exact)
			abort();
		memcpy(exact, m, len);
		question(exact, len, name);
		addresses(exact, len, ips);
		free(exact);
		memcpy(msg, m, len);
		answers_to(&p, len);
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
	bool ok;

	questions();
	answers();
	hints();
	accepted();
	refusals();
	worth();
	noise();
	ok = report("[DNS-30] what the relay reads from the network");
	own_caches();
	ok &= report("[CACHE-08] which resolvers have a cache of their own");
	turned_round();
	ok &= report("[MON-14] what the monitor hears of an answer");
	return !ok;
}
