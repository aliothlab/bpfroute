// SPDX-License-Identifier: GPL-2.0-or-later
/* answers-check: which addresses are worth a record, and what the monitor hears
 * of an answer.
 */
#include "../../src/answers.c"
#include "../../src/conf.h"
#include "../../src/domain.h"
#include "../../src/lib/compiler.h"
#include <stdio.h>

static const struct conf given;
const struct conf *conf = &given;
static int failed;

__u64 domain_bits(const struct conf *c, const char *name)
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

static void test_worth(void)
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

	for (i = 0; i < ARRAY_SIZE(t); i++) {
		ip = (struct ip){ .a[2] = MAPPED };
		if (!inet_pton(AF_INET, t[i].ip, &ip.a[3]))
			inet_pton(AF_INET6, t[i].ip, &ip);
		check(t[i].ip, global_unicast(&ip) == t[i].global);
	}
}

/* what the monitor hears of n addresses that begin with the one at from */
static struct dns_note note_told(int n, int from)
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

static void test_turned_round(void)
{
	static const int sizes[] = { 0, 1, DNS_NOTE_IPS, DNS_NOTE_IPS + 1,
				     ANSWER_IPS };
	struct dns_note first, note;
	int from, n;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(sizes); i++) {
		n = sizes[i];
		first = note_told(n, 0);
		check("as many addresses as there are, up to six",
		      first.nips == (n < DNS_NOTE_IPS ? n : DNS_NOTE_IPS));
		for (from = 1; from < n; from++) {
			note = note_told(n, from);
			check("turned round, the monitor hears of the same",
			      !memcmp(&note, &first, sizeof(note)));
		}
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

	test_worth();
	ok &= report("[DNS-30] which addresses are worth an outbound");
	test_turned_round();
	ok &= report("[MON-14] what the monitor hears of an answer");
	return !ok;
}
