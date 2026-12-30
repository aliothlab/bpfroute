// SPDX-License-Identifier: GPL-2.0-or-later
/* Tests that do not need a network. The names refer to
 * doc/shadowsocks-test-plan.md, the output is KTAP.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <endian.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include "../../src/ss/blake3.h"
#include "../../src/ss/conf.h"
#include "../../src/ss/dns.h"
#include "../../src/ss/history.h"
#include "../../src/lib/compiler.h"
#include "../../src/lib/log.h"
#include "../../src/lib/loop.h"
#include "../../src/lib/strscpy.h"
#include "../../src/ss/proto.h"

static int count, failed;

static void ok(const char *name, bool good, const char *what)
{
	failed += !good;
	printf("%s %d [%s] %s\n", good ? "ok" : "not ok", ++count, name, what);
}

static void unhex(uint8_t *out, const char *s)
{
	for (; *s; s += 2)
		if (sscanf(s, "%2hhx", out++) != 1)
			die("%s is not hexadecimal", s);
}

static struct key key_of(uint8_t first)
{
	uint8_t raw[KEY];
	char text[64];
	struct key k = {};
	int i;

	for (i = 0; i < KEY; i++)
		raw[i] = first + i;
	EVP_EncodeBlock((uint8_t *)text, raw, KEY);
	if (!key_set(&k, text, strlen(text)))
		die("the key is not accepted");
	return k;
}

/* ---- cryptography ---- */

static void test_blake3(void)
{
	/* single-block vectors from test_vectors.json of BLAKE3 */
	static const struct {
		size_t n;
		const char *out;
	} cases[] = {
		{ 0,
		  "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d" },
		{ 1,
		  "b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c" },
		{ 2,
		  "1f166565a7df0098ee65922d7fea425fb18b9943f19d6161e2d17939356168e6" },
		{ 3,
		  "440aba35cb006b61fc17c0529255de438efc06a8c9ebf3f2ddac3b5a86705797" },
		{ 4,
		  "f46085c8190d69022369ce1a18880e9b369c135eb93f3c63550d3e7630e91060" },
		{ 5,
		  "1f24eda69dbcb752847ec3ebb5dd42836d86e58500c7c98d906ecd82ed9ae47f" },
		{ 6,
		  "be96b30b37919fe4379dfbe752ae77b4f7e2ab92f7ff27435f76f2f065f6a5f4" },
		{ 7,
		  "dc3b6485f9d94935329442916b0d059685ba815a1fa2a14107217453a7fc9f0e" },
		{ 8,
		  "2b166978cef14d9d438046c720519d8b1cad707e199746f1562d0c87fbd32940" },
		{ 63,
		  "b6451e30b953c206e34644c6803724e9d2725e0893039cfc49584f991f451af3" },
		{ 64,
		  "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e" },
	};
	struct blake3_context c;
	uint8_t in[BLAKE3_BLOCK] = {}, out[32], want[32];
	bool good = true;
	size_t i, j;

	c = blake3_context("BLAKE3 2019-12-27 16:29:52 test vectors context");
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		memset(in, 0, sizeof(in));
		for (j = 0; j < cases[i].n; j++)
			in[j] = j;
		blake3_derive(&c, in, cases[i].n, out);
		unhex(want, cases[i].out);
		good &= !memcmp(out, want, sizeof(out));
	}
	ok("CR-02", good, "BLAKE3 test vectors");
}

static void test_crypto(void)
{
	/* key 00..1f, salt 80..9f, generated with the BLAKE3 reference
	 * implementation and python-cryptography
	 */
	static const char first[] =
		"26845c543e620461e5de5f7806826948a2cda3ed6f";
	static const char second[] =
		"0f2f3612e9a18f2dbcb89333075a7b068ddd749de8";
	static struct key k, bad; /* static, as in the program */
	uint8_t salt[SALT], p[5 + TAG], q[5 + TAG], want[2][5 + TAG];
	struct aead a, b;
	bool good;
	int i;

	k = key_of(0);
	for (i = 0; i < SALT; i++)
		salt[i] = 0x80 + i;
	unhex(want[0], first);
	unhex(want[1], second);
	aead_open(&a, &k, salt, SALT, true);
	aead_open(&b, &k, salt, SALT, false);
	good = true;
	for (i = 0; i < 2; i++) {
		memcpy(p, "hello", 5);
		seal(&a, p, 5);
		good &= !memcmp(p, want[i], sizeof(p));
		good &= unseal(&b, p, 5) && !memcmp(p, "hello", 5);
	}
	ok("CR-01", good,
	   "AEAD stream matches vectors of another implementation");
	good = true;
	for (i = 0; i < 5 + TAG; i++) {
		b.n = 0;
		memcpy(q, want[0], sizeof(q));
		q[i] ^= 1;
		good &= !unseal(&b, q, 5);
	}
	b.n = 1;
	memcpy(q, want[0], sizeof(q));
	good &= !unseal(&b, q, 5);
	ok("CR-05", good, "modified bytes and wrong nonces are detected");
	aead_close(&a);
	aead_close(&b);

	good = !key_set(&bad, "", 0) &&
	       !key_set(&bad, "AAECAwQFBgcICQoLDA0ODw==", 24) &&
	       /* non-zero bits after the last byte */
	       !key_set(&bad,
			"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=", 44) &&
	       !key_set(&bad, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8A",
			44) &&
	       !key_set(&bad,
			"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh!=", 44) &&
	       key_set(&bad,
		       "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", 44);
	ok("CF-04", good, "only base64 of 32 bytes is accepted as a key");
}

/* ---- replay window ---- */

static void test_window(void)
{
	/* straightforward reference implementation */
	static bool seen[1 << 20];
	struct window w = {};
	uint64_t top = 0, id;
	bool good = true, fits;
	int i, step;

	for (i = 0; i < 2000000 && top < (1 << 20) - 5000; i++) {
		step = random() % 100;
		if (step < 60)
			id = top + random() % 4;
		else if (step < 98)
			id = top -
			     (top ? random() % (top < 2200 ? top : 2200) : 0);
		else
			id = top + random() % 4500;
		fits = !seen[id] && (id >= top || top - id <= WINDOW);
		if (window_fits(&w, id) != fits) {
			good = false;
			break;
		}
		if (!fits)
			continue;
		window_add(&w, id);
		seen[id] = true;
		if (id >= top)
			top = id + 1;
	}
	ok("US-05", good, "the window matches a complete list of packet IDs");
	w = (struct window){};
	good = window_fits(&w, 0) && !window_fits(&w, UINT64_MAX);
	window_add(&w, UINT64_MAX - 1);
	good &= !window_fits(&w, UINT64_MAX - 1) && !window_fits(&w, 0) &&
		!window_fits(&w, UINT64_MAX) &&
		window_fits(&w, UINT64_MAX - WINDOW) &&
		!window_fits(&w, UINT64_MAX - WINDOW - 2);
	ok("US-05", good, "window at the maximum packet ID");
}

/* ---- headers ---- */

static void test_header(void)
{
	static struct key k;
	struct target t = {}, got;
	struct request r;
	uint8_t out[REQUEST_MAX + 1000], *payload, data[1000] = {};
	bool good = true, padded = true;
	size_t len, n, i;

	k = key_of(7);
	strscpy(t.name, "example.com", sizeof(t.name));
	t.addr.sin6_port = htons(443);
	for (i = 0; i <= 1000; i++) {
		struct aead a;

		n = request_make(&k, &a, &t, (struct iovec){ data, i }, out);
		aead_close(&a);
		good &= !request_first(&k, out, &r).reason &&
			n == REQUEST_FIRST + r.rest + TAG &&
			!request_second(&r, out + REQUEST_FIRST, &got, &payload,
					&len)
				 .reason &&
			len == i && !strcmp(got.name, t.name) &&
			got.addr.sin6_port == t.addr.sin6_port;
		aead_close(&r.aead);
		padded &= i >= PAD_MAX ? r.rest == 15 + 2 + i :
					 r.rest > 15 + 2 + i;
	}
	ok("TC-02", good, "requests can be parsed, 0 to 1000 bytes");
	ok("TC-02", padded, "padding only below 900 bytes");
}

/* ---- DNS ---- */

/* Build a response with these records after the question. */
static size_t answer(uint8_t *p, const uint8_t *q, size_t qlen,
		     const void *records, size_t n, int nrecords)
{
	qlen -= 11;
	memcpy(p, q, qlen);
	p[2] = 0x81;
	p[3] = 0x80;
	p[7] = nrecords;
	p[11] = 0;
	memcpy(p + qlen, records, n);
	return qlen + n;
}

/* Result of the last response. */
static struct in6_addr dns_found[DNS_ADDRS];
static uint32_t ttl;

static int addresses(const uint8_t *p, size_t n, const uint8_t *q, size_t qlen,
		     int max)
{
	struct dns_addrs addrs = { dns_found, max, 0 };
	int found = dns_answer(p, n, q, qlen, &addrs);

	ttl = addrs.ttl;
	return found;
}

static void test_dns(void)
{
	static const uint8_t records[] = {
		0xc0, 12, 0, 5, 0, 1, 0, 1, 0, 9, 0, 4, 1, 'b', 0xc0, 16,
		/* uncompressed name, other type, too short, too long */
		1, 'b', 2, 't', 't', 0, 0, 1, 0, 1, 0, 1, 0, 8, 0, 4, 192, 0, 2,
		1, 0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 9, 0, 3, 2, 'h', 'i', 0xc0,
		12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 3, 1, 2, 3, 0xc0, 12, 0, 1, 0, 1,
		0, 0, 0, 9, 0, 4, 192, 0, 2, 2
	};
	uint8_t q[DNS_QUESTION_MAX], p[512], *exact;
	size_t qlen, n, i;
	bool good = true;
	int r, last = -1;

	qlen = dns_question(q, 0x1234, "a.tt", 1);
	n = answer(p, q, qlen, records, sizeof(records), 5);
	ok("DN-01",
	   addresses(p, n, q, qlen, DNS_ADDRS) == 2 &&
		   dns_found[0].s6_addr[15] == 1 &&
		   dns_found[1].s6_addr[15] == 2 &&
		   IN6_IS_ADDR_V4MAPPED(&dns_found[0]),
	   "after a CNAME, between other records");
	ok("DN-01", addresses(p, n, q, qlen, 1) == 1,
	   "limited to the size of the array");
	/* TTLs: 9 s for the last record, 65544 s for the one before, 65545 s
	 * for the CNAME
	 */
	good = addresses(p, n, q, qlen, DNS_ADDRS) == 2 && ttl == 9;
	good &= addresses(p, n, q, qlen, 1) == 1 && ttl == 65544;
	p[n - 10] = 0x7f;
	good &= addresses(p, n, q, qlen, DNS_ADDRS) == 2 && ttl == 9;
	ok("WH-02", good, "lifetime is the shortest TTL");
	p[n - 10] = 0x80;
	ok("WH-02", addresses(p, n, q, qlen, DNS_ADDRS) == 2 && ttl == 0,
	   "TTL with the highest bit set counts as 0");
	p[n - 10] = 0;
	good = true;
	for (i = 0; i <= n; i++) {
		/* on the heap, to detect reads out of bounds */
		exact = malloc(i ? i : 1);
		if (!exact)
			die("out of memory");
		memcpy(exact, p, i);
		r = addresses(exact, i, q, qlen, DNS_ADDRS);
		free(exact);
		good &= r >= last && (i >= qlen - 11 || r == -1);
		last = r;
	}
	ok("DN-06", good,
	   "truncated at any position: complete records are used");
	p[12 + 1] = 'A';
	good = addresses(p, n, q, qlen, DNS_ADDRS) == 2;
	p[12 + 1] = 'c';
	good &= addresses(p, n, q, qlen, DNS_ADDRS) == -1;
	p[12 + 1] = 'a';
	p[3] = 0x83;
	good &= addresses(p, n, q, qlen, DNS_ADDRS) == 0;
	ok("DN-06", good, "case, another name, error response");
}

/* ---- timers and clocks ---- */

static int fired[4], nfired;

/* Clocks used by proto.c, set by the tests. */
static time_t real, up;

int clock_gettime(clockid_t which, struct timespec *ts)
{
	if (!up)
		return syscall(SYS_clock_gettime, which, ts);
	*ts = (struct timespec){ .tv_sec = which == CLOCK_REALTIME ? real :
								     up };
	return 0;
}

static struct refusal ask(time_t made)
{
	static uint8_t p[REQUEST_MAX + 1];
	const struct key key = {};
	const time_t now = real;
	char x[] = "x";
	struct target to = {};
	struct request r = {};
	struct aead a = {};
	struct refusal why;

	to.addr.sin6_family = AF_INET6;
	to.addr.sin6_port = htons(7);
	real = made;
	request_make(&key, &a, &to, (struct iovec){ x, 1 }, p);
	real = now;
	why = request_first(&key, p, &r);
	aead_close(&a);
	aead_close(&r.aead);
	return why;
}

static bool taken(time_t made)
{
	return !ask(made).reason;
}

static bool refused(time_t made, enum refusal_reason reason, uint64_t by)
{
	struct refusal why = ask(made);

	return why.reason == reason && why.by == by;
}

/* Start a process with the record left by the previous one. */
static uint64_t *start(uint64_t left)
{
	int fd = memfd_create("record", MFD_CLOEXEC);
	uint64_t *at;

	if (fd < 0 || write(fd, &left, sizeof(left)) != sizeof(left))
		exit(1);
	at = mmap(NULL, sizeof(*at), PROT_READ, MAP_SHARED, fd, 0);
	fresh_init(fd);
	return at;
}

static void test_start(void)
{
	uint64_t *record;

	real = 1800000000;
	up = 5;
	record = start(0);
	ok("RP-06", !taken(real) && !taken(real + 25) && taken(real + 26),
	   "shortly after boot: requests that may predate it are rejected");
	up += 40;
	real += 40;
	ok("RP-06", !taken(real - 15) && taken(real - 14),
	   "40 seconds later as well");
	up += 60;
	real += 60;
	ok("RP-06", !taken(real - 31) && taken(real - 30) && taken(real + 30),
	   "after that all with a valid timestamp are accepted");
	ok("RP-15",
	   *record == (uint64_t)real + 30 && !taken(real + 31) &&
		   *record == (uint64_t)real + 30,
	   "only the latest accepted timestamp is saved");
	start(*record);
	ok("RP-15", !taken(real) && !taken(real + 30),
	   "after a restart: requests that may have been accepted are rejected");
	real++;
	ok("RP-15", taken(real + 30), "a newer one is accepted");
	real += 60;
	ok("RP-15", taken(real - 29),
	   "after a minute all with a valid timestamp are accepted");

	/* no hardware clock: the system starts with a time in the past */
	real = 1000;
	start(0);
	real = 1800000000;
	ok("RP-13", taken(real) && taken(real - 30),
	   "clock set forward after the start: no effect");
	start(0);
	real -= 7200;
	ok("RP-13", taken(real), "clock set back, no requests accepted before");
	real += 7200;
	record = start(real - 100);
	ok("RP-16", taken(real), "valid timestamp");
	real -= 31;
	ok("RP-16", !taken(real) && !taken(real + 30),
	   "clock set back by 31 seconds: requests that may no longer be in the history are rejected");
	real += 3;
	ok("RP-16", taken(real + 30) && taken(real + 30),
	   "newer ones are accepted, any number per second");
	real -= 1;
	ok("RP-16", taken(real + 30),
	   "clock set back by a second: still accepted");
	real -= 3600;
	ok("RP-16", !taken(real) && !taken(real + 30),
	   "clock set back by an hour: requests are rejected, as old ones would be valid again");
	start(*record);
	ok("RP-16", !taken(real) && !taken(real + 30),
	   "after a restart as well");
	real += 3600 + 61;
	ok("RP-16", taken(real) && taken(real - 29),
	   "clock corrected: all with a valid timestamp are accepted");
	up = 0;
}

/* Reported reason and difference in time. */
static void test_time_reasons(void)
{
	const time_t now = 1800000000;
	bool good = true;
	int i;

	real = now;
	up = 1000;
	start(now - 100);
	ok("RP-17",
	   taken(now) && taken(now - 30) && taken(now + 30) &&
		   refused(now - 31, REFUSAL_BEHIND, 31) &&
		   refused(now + 31, REFUSAL_AHEAD, 31),
	   "30 seconds are accepted, 31 are not");
	ok("RP-17",
	   refused(0, REFUSAL_BEHIND, now) &&
		   refused(-1, REFUSAL_AHEAD, UINT64_MAX - now),
	   "minimum and maximum timestamp");
	start(now - 10);
	ok("RP-17",
	   refused(now - 10, REFUSAL_BEFORE_HISTORY, 1) &&
		   refused(now - 30, REFUSAL_BEFORE_HISTORY, 21) &&
		   taken(now - 9),
	   "valid timestamp, but not newer than those accepted before the start");
	start(now + 10);
	ok("RP-17", refused(now, REFUSAL_BEFORE_HISTORY, 11),
	   "also if the clock of the device is behind that of another device");
	start(now - 10);
	ok("RP-17", refused(now - 40, REFUSAL_BEHIND, 40),
	   "two reasons: the permanent one is reported");
	for (i = 0; i < 10000; i++) {
		time_t last = now + random() % 100 - 50;
		time_t made = now + random() % 100 - 50;

		start(last);
		good &= taken(made) == (labs(made - now) <= 30 && made > last);
	}
	ok("RP-17", good, "no accepted request violates one of the rules");
	up = 0;
}

static void test_refusals(void)
{
	char a[REFUSAL_TEXT], b[REFUSAL_TEXT];
	struct refusal x = {}, y = {};
	bool good = true;

	for (x.reason = 1; x.reason < REFUSAL_MAX; x.reason++) {
		good &= refusal_str(x, a) && *refusal_str(x, a);
		/* the network must not be able to cause warnings */
		good &= x.reason == REFUSAL_NO_MEMORY ||
			refusal_level(x) >= LOG_NOTICE;
		for (y.reason = 1; y.reason < x.reason; y.reason++)
			good &= !!strcmp(refusal_str(x, a), refusal_str(y, b));
	}
	ok("RP-18", good, "each reason has its own message and level");
	x = (struct refusal){ REFUSAL_AHEAD, UINT64_MAX };
	ok("RP-18",
	   !strcmp(refusal_str(x, a),
		   "timestamp is ahead of local clock by 18446744073709551615 s"),
	   "the longest message is not truncated");
}

/* Compare with a list that never expires entries. */
static void test_history(void)
{
	enum { SALTS = 200000, PART = 12 };
	static time_t came[SALTS]; /* 0: not seen */
	const time_t began = 5000;
	const struct blake3_context spread = blake3_context("salts");
	int made = 0, again = 0, lost = 0, x;
	bool found = true, missed = true;
	uint8_t salt[SALT] = {}, number[BLAKE3_BLOCK] = {};
	struct past p;

	up = began;
	history_init();
	ok("RP-24", !history_add(salt).received, "first salt is new");
	p = history_add(salt);
	ok("RP-24", p.received && !p.age_s, "immediate replay is detected");
	up += 100000;
	p = history_add(salt);
	ok("RP-24", p.received && p.age_s == 100000,
	   "replay after a day as well");
	salt[PART - 1] = 1;
	p = history_add(salt);
	ok("RP-24", !p.received && p.age_s == 100000,
	   "another salt: not seen since the start");

	while (made < SALTS) {
		/* a quarter of them repeats one of the last 100000 */
		if (made && !(random() % 4))
			x = made - 1 -
			    random() % (made < 100000 ? made : 100000);
		else
			x = made++;
		memcpy(number, &x, sizeof(x));
		blake3_derive(&spread, number, sizeof(number), salt);
		p = history_add(salt);
		if (p.received) {
			found &= came[x] && up - came[x] == p.age_s;
			again++;
		} else {
			missed &= !came[x] || up - came[x] > p.age_s;
			lost += !!came[x];
			came[x] = up;
		}
		up += !(random() % 8);
	}
	ok("RP-24", found && again > 10000,
	   "salts reported as seen were seen, at the reported time");
	ok("RP-24", missed && lost > 1000,
	   "salts reported as not seen in a period were not");
	up = 0;
}

/* The same for addresses, where the last occurrence counts. */
static void test_addresses(void)
{
	enum { ADDRESSES = 1000, PLACES = 256 };
	static time_t came[2][ADDRESSES];
	static const struct server servers[2];
	const time_t began = 5000;
	bool found = true, missed = true, kept = true;
	int again = 0, lost = 0, dropped = 0, i, x, s;
	struct in6_addr a = { .s6_addr = { 0xfd } };
	struct past p;

	up = began;
	history_init();
	up += 100;
	p = history_address(&servers[0], &a);
	ok("AD-05", !p.received && p.age_s == 100,
	   "first address: not seen since the start");
	up += 50;
	p = history_address(&servers[0], &a);
	ok("AD-05", p.received && p.age_s == 50, "same address is known");
	up += 5;
	p = history_address(&servers[0], &a);
	ok("AD-05", p.received && p.age_s == 5, "time since the last use");
	p = history_address(&servers[1], &a);
	ok("AD-05", !p.received && p.age_s == 155,
	   "counted separately for each server");
	history_drop_address();
	up += 3;
	p = history_address(&servers[1], &a);
	ok("AD-05", !p.received && p.age_s <= 3,
	   "an address that is not recorded is new again");
	p = history_address(&servers[0], &a);
	ok("AD-05", p.received && p.age_s == 3, "the others are kept");

	up += 10;
	for (i = 0; i < 200000; i++) {
		/* some addresses are frequent, most are rare */
		x = random() % (random() % 2 ? 50 : ADDRESSES);
		s = random() % 2;
		a.s6_addr[14] = 1 + x / 256;
		a.s6_addr[15] = x;
		p = history_address(&servers[s], &a);
		if (p.received) {
			found &= came[s][x] && up - came[s][x] == p.age_s;
			again++;
		} else {
			/* an age of 0 s is not reported */
			missed &= !came[s][x] || !p.age_s ||
				  up - came[s][x] > p.age_s;
			lost += !!came[s][x];
		}
		came[s][x] = up;
		if (!p.received && !(random() % 50)) {
			history_drop_address();
			dropped++;
		}
		up += !(random() % 8);
	}
	ok("AD-05", found && again > 10000,
	   "salts reported as seen were seen, at the reported time");
	ok("AD-05", missed && lost > 1000 && dropped > 100,
	   "salts reported as not seen in a period were not");

	for (x = 0; x < 2 * PLACES; x++) {
		a.s6_addr[14] = 100 + x / 256;
		a.s6_addr[15] = x;
		history_address(&servers[0], &a);
	}
	for (x = PLACES; x < 2 * PLACES; x++) {
		a.s6_addr[14] = 100 + x / 256;
		a.s6_addr[15] = x;
		kept &= history_address(&servers[0], &a).received;
	}
	ok("AD-05", kept, "the last 256 addresses are always known");
	up = 0;
}

static void fire(struct timer *t);
static struct timers queue = { .ms = 30, .fire = fire };
static struct timer timers[4];

static void fire(struct timer *t)
{
	fired[nfired++] = t - timers;
	/* stops another timer that is also due */
	if (t == &timers[1])
		timer_stop(&queue, &timers[3]);
}

static void test_timers(void)
{
	int64_t start;
	int i;

	loop_init();
	timers_add(&queue);
	for (i = 0; i < 4; i++)
		timer_set(&queue, &timers[i]);
	timer_stop(&queue, &timers[2]);
	timer_stop(&queue, &timers[2]);
	start = loop_now();
	while (nfired < 2)
		loop_once(1000);
	loop_once(50);
	ok("LF-07",
	   nfired == 2 && !fired[0] && fired[1] == 1 &&
		   loop_now() - start >= 30,
	   "timers expire in order, once, and not after they are stopped");
}

static int pipes[2][2], nread, nsettled;
static void settle(struct timer *t);
static struct timers settled = { .ms = 0, .fire = settle };
static struct timer settling;

static void settle(struct timer *t)
{
	(void)t;
	nsettled += nread == 2;
}

static void on_byte(struct watch *w, uint32_t events)
{
	char c;

	(void)events;
	nread += read(w->fd, &c, 1) == 1;
	timer_set(&settled, &settling);
}

static void test_settled(void)
{
	struct watch w[2];
	bool good = true;
	int i;

	timers_add(&settled);
	for (i = 0; i < 2; i++) {
		good &= !pipe(pipes[i]) && write(pipes[i][1], "", 1) == 1;
		w[i] = (struct watch){ .fd = pipes[i][0], .ready = on_byte };
		good &= watch_set(&w[i], EPOLLIN);
	}
	loop_once(1000);
	ok("LF-09", good && nread == 2 && nsettled == 1,
	   "a timer of 0 ms expires once, after all pending events");
	loop_once(20);
	ok("LF-09", nsettled == 1, "and not again");
	for (i = 0; i < 2; i++) {
		watch_close(&w[i]);
		close(pipes[i][1]);
	}
}

int main(void)
{
	crypto_init();
	puts("KTAP version 1");
	test_blake3();
	test_crypto();
	test_window();
	test_header();
	test_dns();
	test_start();
	test_time_reasons();
	test_refusals();
	test_history();
	test_addresses();
	test_timers();
	test_settled();
	printf("1..%d\n# Totals: pass:%d fail:%d\n", count, count - failed,
	       failed);
	return !!failed;
}
