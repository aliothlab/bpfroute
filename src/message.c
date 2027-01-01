// SPDX-License-Identifier: GPL-2.0-or-later
/* Parsing of DNS messages for the relay and the cache. */
#include <stdbool.h>
#include <string.h>
#include "address.h"
#include "message.h"

#define REFUSED 5

enum { TYPE_A = 1, TYPE_AAAA = 28, TYPE_SVCB = 64, TYPE_HTTPS = 65 };
enum { SVCB_IPV4HINT = 4, SVCB_IPV6HINT = 6 };

size_t message_question(const __u8 *m, size_t n, char name[DNS_NAME])
{
	size_t at = MESSAGE_HEAD, len = 0, i;
	bool plain = true;
	__u8 c;

	if (n < MESSAGE_HEAD || m[4] || m[5] != 1)
		return 0;
	while (at < n && m[at]) {
		if (m[at] > 63 || at + 1 + m[at] >= n ||
		    len + m[at] + 1 >= DNS_NAME)
			return 0;
		for (i = 1; i <= m[at]; i++) {
			c = m[at + i];
			if (c >= 'A' && c <= 'Z')
				c += 'a' - 'A';
			plain &= c && c != '.';
			name[len++] = c;
		}
		name[len++] = '.';
		at += 1 + m[at];
	}
	name[plain && len ? len - 1 : 0] = '\0';
	at += 5;
	return at <= n ? at : 0;
}

size_t message_refuse(__u8 *m, size_t end)
{
	m[2] = (m[2] & 0x79) | 0x80;
	m[3] = 0x80 | REFUSED;
	memset(m + 6, 0, 6);
	return end;
}

size_t message_truncate(__u8 *m, size_t end)
{
	m[2] |= 0x02;
	memset(m + 6, 0, 6);
	return end;
}

size_t message_skip_name(const __u8 *m, size_t n, size_t at)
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

struct found {
	struct ip *ips;
	int n, max;
};

/* an address record, or a hint with several addresses */
static void find(struct found *f, const __u8 *a, size_t n, size_t size)
{
	struct ip *ip;

	for (; n >= size && f->n < f->max; n -= size, a += size) {
		ip = &f->ips[f->n++];
		*ip = (struct ip){ .a[2] = size == 4 ? MAPPED : 0 };
		memcpy(size == 4 ? &ip->a[3] : &ip->a[0], a, size);
	}
}

/* RFC 9460 2.2 and 7.3: a client may connect to the addresses in a hint
 * directly. The target name is never compressed.
 */
static void find_hints(struct found *f, const __u8 *a, size_t n)
{
	size_t at = message_skip_name(a, n, 2), key, len;

	for (; at + 4 <= n; at += len) {
		key = a[at] << 8 | a[at + 1];
		len = a[at + 2] << 8 | a[at + 3];
		at += 4;
		if (at + len > n)
			return;
		if (key == SVCB_IPV4HINT)
			find(f, a + at, len, 4);
		else if (key == SVCB_IPV6HINT)
			find(f, a + at, len, 16);
	}
}

int message_addresses(const __u8 *m, size_t n, struct ip *ips, int max)
{
	unsigned int questions, records, type = 0, class, len;
	struct found f = { .ips = ips, .max = max };
	size_t at = MESSAGE_HEAD;

	if (n < MESSAGE_HEAD || !(m[2] & 0x80) || m[3] & 0x0f)
		return 0;
	questions = m[4] << 8 | m[5];
	records = m[6] << 8 | m[7];
	while (questions--) {
		at = message_skip_name(m, n, at) + 4;
		if (at > n)
			return 0;
		type = m[at - 4] << 8 | m[at - 3];
	}
	if (type == TYPE_SVCB || type == TYPE_HTTPS)
		records += (m[8] << 8 | m[9]) + (m[10] << 8 | m[11]);
	while (records--) {
		at = message_skip_name(m, n, at);
		if (at + 10 > n)
			break;
		type = m[at] << 8 | m[at + 1];
		class = m[at + 2] << 8 | m[at + 3];
		len = m[at + 8] << 8 | m[at + 9];
		at += 10;
		if (at + len > n)
			break;
		if (class == 1 && type == TYPE_A && len == 4)
			find(&f, m + at, 4, 4);
		else if (class == 1 && type == TYPE_AAAA && len == 16)
			find(&f, m + at, 16, 16);
		else if (class == 1 &&
			 (type == TYPE_SVCB || type == TYPE_HTTPS))
			find_hints(&f, m + at, len);
		at += len;
	}
	return f.n;
}
