// SPDX-License-Identifier: GPL-2.0-or-later
/* What the relay remembers of the answers that it gives: their addresses, for
 * domain(), and what it tells the monitor.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "dns: " __VA_ARGS__
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "address.h"
#include "answers.h"
#include "message.h"
#include "records.h"
#include "stats.h"
#include "bpf/stats.h"
#include "lib/log.h"
#include "lib/strscpy.h"

static int notes_fd = -1;

/* Only addresses of the public internet are worth an outbound of their own. */
static bool global_unicast(const struct ip *ip)
{
	__u32 a = ntohl(ip->a[3]);

	if (!is_v4(ip))
		return (ntohl(ip->a[0]) >> 29) == 1;
	return a >> 24 && a >> 24 != 10 && a >> 24 != 127 && a >> 28 < 14 &&
	       a >> 22 != (100 << 2 | 1) && a >> 16 != 0xa9fe &&
	       a >> 20 != 0xac1 && a >> 16 != 0xc0a8;
}

bool answer_read(const __u8 *m, size_t n, __u8 out, bool cached,
		 struct answer *a)
{
	size_t end;

	memset(a, 0, sizeof(*a));
	end = message_question(m, n, a->name);
	if (!end)
		return false;
	a->n = message_addresses(m, n, a->ips, ANSWER_IPS);
	a->qtype = m[end - 4] << 8 | m[end - 3];
	a->rcode = m[3] & 0x0f;
	a->out = out;
	a->cached = cached;
	return true;
}

static int by_address(const void *a, const void *b)
{
	return memcmp(a, b, sizeof(struct ip));
}

/* Servers turn the addresses of an answer round. The monitor hears of them in
 * one order, so that of many it hears of the same few each time.
 */
static void tell_monitor(const struct ip *client,
			 const struct dns_query_src *query,
			 const struct answer *a)
{
	struct ip ips[ANSWER_IPS];
	struct dns_note note = {
		.client = *client,
		.query = *query,
		.qtype = a->qtype,
		.out = a->out,
		.rcode = a->rcode,
		.nips = a->n < DNS_NOTE_IPS ? a->n : DNS_NOTE_IPS,
		.cached = a->cached,
	};

	memcpy(ips, a->ips, a->n * sizeof(ips[0]));
	qsort(ips, a->n, sizeof(ips[0]), by_address);
	memcpy(note.ips, ips, note.nips * sizeof(ips[0]));
	memcpy(note.name, a->name, sizeof(note.name));
	if (write(notes_fd, &note, sizeof(note)) == sizeof(note))
		return;
	if (errno == EAGAIN) {
		stats_count(STAT_ANSWER_LOST);
	} else {
		close(notes_fd);
		notes_fd = -1;
	}
}

/* `bpfroute route` asks for a name to say what would become of it for others. It
 * goes nowhere with the answer, so to it the addresses stand for nothing.
 */
static const char *own_proc(void)
{
	static char path[PATH_MAX];

	if (!path[0] && readlink("/proc/self/exe", path, sizeof(path) - 1) < 0)
		die("/proc/self/exe: %s", strerror(errno));
	return basename(path);
}

static bool asked_by_us(const struct dns_query_src *query)
{
	return !from_device(query) &&
	       !strncmp(query->program.proc, own_proc(), PROC_NAME - 1);
}

/* A name may hold any byte, and one that ends a line would begin another in the
 * journal.
 */
static const char *printable(char *s)
{
	char *c;

	for (c = s; *c; c++)
		if ((__u8)*c < ' ' || *c == 0x7f)
			*c = '?';
	return s;
}

static void tell_conflict(const struct dns_query_src *query, const char *asked,
			  char *other, const struct ip *ip)
{
	char name[DNS_NAME], proc[PROC_NAME], at[INET6_ADDRSTRLEN];
	const char *who = "an unknown program";

	stats_count(STAT_DOMAIN_CONFLICT);
	strscpy(name, asked, sizeof(name));
	strscpy(at, ip_str(ip), sizeof(at));
	if (from_device(query)) {
		who = device_str(query->noted.source);
	} else if (query->program.proc[0]) {
		strscpy(proc, query->program.proc, sizeof(proc));
		who = printable(proc);
	}
	pr_ratelimited(LOG_NOTICE,
		       "domain conflict: %s and %s share %s, queried by %s",
		       printable(name), printable(other), at, who);
}

void answer_record(const struct ip *client, const struct dns_query_src *query,
		   const struct answer *a)
{
	const struct ip *shared = NULL;
	char other[DNS_NAME];
	int i;

	for (i = 0; i < a->n && !asked_by_us(query); i++)
		if (global_unicast(&a->ips[i]) &&
		    records_put(query, &a->ips[i], a->name, other))
			shared = &a->ips[i];
	if (shared)
		tell_conflict(query, a->name, other, shared);
	if (notes_fd >= 0)
		tell_monitor(client, query, a);
}

void answers_notes(int fd)
{
	if (notes_fd >= 0)
		close(notes_fd);
	notes_fd = fd;
}

void answers_init(void)
{
	own_proc();
}
