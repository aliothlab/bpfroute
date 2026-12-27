// SPDX-License-Identifier: GPL-2.0-or-later
#define pr_fmt(fmt) fmt
#include <endian.h>
#include <errno.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/mman.h>
#include "lib/log.h"
#include "proto.h"

#define NS 1000000000ll

enum { TO_SERVER, TO_CLIENT };

/* The newest time that a server has taken a request with, and what it was when
 * the memory of salts and packets was last of no use: that begins with the process,
 * while the first is kept for the next one.
 */
static uint64_t none, *newest = &none, before;
/* when the machine started, by the wall clock */
static int64_t booted;

static uint64_t get16(const uint8_t *p)
{
	return p[0] << 8 | p[1];
}

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = v >> 8;
	p[1] = v;
}

static uint64_t get64(const uint8_t *p)
{
	uint64_t v;

	memcpy(&v, p, sizeof(v));
	return be64toh(v);
}

static void put64(uint8_t *p, uint64_t v)
{
	v = htobe64(v);
	memcpy(p, &v, sizeof(v));
}

static int64_t clock_ns(clockid_t which)
{
	struct timespec ts;

	clock_gettime(which, &ts);
	return ts.tv_sec * NS + ts.tv_nsec;
}

static uint64_t wall(void)
{
	return clock_ns(CLOCK_REALTIME) / NS;
}

void fresh_init(int record)
{
	void *at;

	if (record < 0)
		return;
	at = mmap(NULL, sizeof(*newest), PROT_READ | PROT_WRITE, MAP_SHARED,
		  record, 0);
	if (at == MAP_FAILED)
		die("-r: %s", strerror(errno));
	close(record);
	newest = at;
	before = *newest;
}

static struct refusal check_clock(uint64_t ts)
{
	uint64_t now = wall();

	if (now > ts && now - ts > TS_MAX)
		return (struct refusal){ REFUSAL_BEHIND, now - ts };
	if (ts > now && ts - now > TS_MAX)
		return (struct refusal){ REFUSAL_AHEAD, ts - now };
	return ACCEPTED;
}

/* What was seen is known for as long as it could be in time, REMEMBER_MS, unless
 * this process did not run yet or the clock has been set back since. Then the time
 * itself has to tell: nothing is taken that is not newer than all before it, RFC
 * 8446 8.2. If nothing was taken since the machine started, it is what may have
 * been taken before that, with a time of at most TS_MAX later.
 */
static struct refusal check_request_time(uint64_t ts)
{
	int64_t boot = clock_ns(CLOCK_REALTIME) - clock_ns(CLOCK_BOOTTIME);
	struct refusal why = check_clock(ts);
	uint64_t last;

	if (boot < booted - NS)
		before = *newest;
	if (boot < booted - NS || boot > booted)
		booted = boot;
	if (why.reason)
		return why;
	last = before ?: (uint64_t)(boot / NS) + TS_MAX;
	if (ts <= last)
		return (struct refusal){ REFUSAL_BEFORE_HISTORY,
					 last - ts + 1 };
	if (ts > *newest)
		*newest = ts;
	return ACCEPTED;
}

size_t addr_put(uint8_t *p, const struct target *t)
{
	const struct in6_addr *a = &t->addr.sin6_addr;
	size_t n;

	if (t->name[0]) {
		n = strlen(t->name);
		p[0] = 3;
		p[1] = n;
		memcpy(p + 2, t->name, n);
		n += 2;
	} else if (IN6_IS_ADDR_V4MAPPED(a)) {
		p[0] = 1;
		memcpy(p + 1, a->s6_addr + 12, 4);
		n = 5;
	} else {
		p[0] = 4;
		memcpy(p + 1, a, 16);
		n = 17;
	}
	memcpy(p + n, &t->addr.sin6_port, 2);
	return n + 2;
}

static void set_v4(struct in6_addr *a, const void *v4)
{
	memset(a, 0, 10);
	memset(a->s6_addr + 10, 0xff, 2);
	memcpy(a->s6_addr + 12, v4, 4);
}

bool name_good(const char *s)
{
	size_t label = 0;

	if (strlen(s) > NAME_MAX_LEN)
		return false;
	for (; *s; s++) {
		if (*s == '.') {
			if (!label)
				return false;
			label = 0;
		} else if (*s <= ' ' || *s >= 0x7f || ++label > 63) {
			return false;
		}
	}
	return label;
}

/* One that is an address is an address. */
static bool name_get(const uint8_t *p, size_t n, struct target *t)
{
	struct in_addr v4;

	if (n && p[n - 1] == '.')
		n--;
	if (!n || n > NAME_MAX_LEN)
		return false;
	memcpy(t->name, p, n);
	t->name[n] = 0;
	if (inet_pton(AF_INET, t->name, &v4) == 1)
		set_v4(&t->addr.sin6_addr, &v4);
	else if (inet_pton(AF_INET6, t->name, &t->addr.sin6_addr) != 1)
		return strlen(t->name) == n && name_good(t->name);
	memset(t->name, 0, sizeof(t->name));
	return true;
}

size_t addr_get(const uint8_t *p, size_t n, struct target *t)
{
	size_t len;

	memset(t, 0, sizeof(*t));
	t->addr.sin6_family = AF_INET6;
	if (n < 2)
		return 0;
	switch (p[0]) {
	case 1:
		len = 5;
		break;
	case 3:
		len = 2 + p[1];
		break;
	case 4:
		len = 17;
		break;
	default:
		return 0;
	}
	if (n < len + 2)
		return 0;
	if (p[0] == 1)
		set_v4(&t->addr.sin6_addr, p + 1);
	else if (p[0] == 4)
		memcpy(&t->addr.sin6_addr, p + 1, 16);
	else if (!name_get(p + 2, p[1], t))
		return 0;
	memcpy(&t->addr.sin6_port, p + len, 2);
	return t->addr.sin6_port ? len + 2 : 0;
}

/* For what is short, so that its length does not tell what it is. */
static uint16_t padding(size_t len)
{
	uint16_t n;

	if (len >= PAD_MAX)
		return 0;
	random_bytes(&n, sizeof(n));
	return n % (PAD_MAX - len) + 1;
}

/* ---- streams ---- */

struct refusal request_first(const struct key *key, uint8_t *p,
			     struct request *r)
{
	struct refusal why;

	r->aead.ctx = NULL;
	memcpy(r->salt, p, SALT);
	p += SALT;
	if (!aead_open(&r->aead, key, r->salt, SALT, false))
		return REFUSED(NO_MEMORY);
	if (!unseal(&r->aead, p, REQUEST_FIXED))
		return REFUSED(NOT_AUTHENTIC);
	if (p[0] != TO_SERVER)
		return REFUSED(HEADER_TYPE);
	why = check_request_time(get64(p + 1));
	if (why.reason)
		return why;
	r->rest = get16(p + 9);
	return ACCEPTED;
}

struct refusal request_second(struct request *r, uint8_t *p, struct target *t,
			      uint8_t **payload, size_t *len)
{
	size_t n = r->rest, at, pad;

	if (!unseal(&r->aead, p, n))
		return REFUSED(HEADER_NOT_AUTHENTIC);
	at = addr_get(p, n, t);
	if (!at)
		return REFUSED(ADDRESS);
	if (n - at < 2)
		return REFUSED(HEADER_LENGTH);
	pad = get16(p + at);
	at += 2;
	if (n - at < pad)
		return REFUSED(HEADER_LENGTH);
	*payload = p + at + pad;
	*len = n - at - pad;
	return pad || *len ? ACCEPTED : REFUSED(NO_PADDING);
}

size_t request_make(const struct key *key, struct aead *a,
		    const struct target *t, const void *payload, size_t len,
		    uint8_t salt[SALT], uint8_t *out)
{
	uint16_t pad = padding(len);
	uint8_t *p = out, *fixed;
	size_t n;

	random_bytes(salt, SALT);
	memcpy(p, salt, SALT);
	p += SALT;
	if (!aead_open(a, key, salt, SALT, true))
		return 0;
	fixed = p;
	p += REQUEST_FIXED + TAG;
	n = addr_put(p, t);
	put16(p + n, pad);
	n += 2;
	memset(p + n, 0, pad);
	n += pad;
	if (len)
		memcpy(p + n, payload, len);
	n += len;
	fixed[0] = TO_SERVER;
	put64(fixed + 1, wall());
	put16(fixed + 9, n);
	seal(a, fixed, REQUEST_FIXED);
	seal(a, p, n);
	return p + n + TAG - out;
}

struct refusal response_first(const struct key *key,
			      const uint8_t request[SALT], struct aead *a,
			      uint8_t *p, size_t *next)
{
	struct refusal why;

	if (!aead_open(a, key, p, SALT, false))
		return REFUSED(NO_MEMORY);
	p += SALT;
	if (!unseal(a, p, RESPONSE_FIXED))
		return REFUSED(NOT_AUTHENTIC);
	if (p[0] != TO_CLIENT)
		return REFUSED(HEADER_TYPE);
	why = check_clock(get64(p + 1));
	if (why.reason)
		return why;
	if (memcmp(p + 9, request, SALT))
		return REFUSED(OTHER_REQUEST);
	*next = get16(p + 9 + SALT);
	return ACCEPTED;
}

bool response_make(const struct key *key, const uint8_t request[SALT],
		   struct aead *a, size_t len, uint8_t *out)
{
	random_bytes(out, SALT);
	if (!aead_open(a, key, out, SALT, true))
		return false;
	out += SALT;
	out[0] = TO_CLIENT;
	put64(out + 1, wall());
	memcpy(out + 9, request, SALT);
	put16(out + 9 + SALT, len);
	seal(a, out, RESPONSE_FIXED);
	return true;
}

/* ---- packets ---- */

struct refusal packet_head(const struct key *key, const uint8_t *p, size_t n,
			   struct packet *k)
{
	if (n < BLOCK + TAG)
		return REFUSED(TRUNCATED);
	key_block(key->decrypt, p, k->head);
	k->session = get64(k->head);
	k->id = get64(k->head + 8);
	return ACCEPTED;
}

struct refusal packet_body(struct aead *a, bool answer, uint8_t *p, size_t n,
			   struct packet *k)
{
	size_t at = 1 + 8, pad;
	struct refusal why;

	p += BLOCK;
	n -= BLOCK + TAG;
	if (!unseal_with(a, k->head + 4, p, n))
		return REFUSED(NOT_AUTHENTIC);
	if (n < at + (answer ? 8 : 0) + 2)
		return REFUSED(HEADER_LENGTH);
	if (p[0] != (answer ? TO_CLIENT : TO_SERVER))
		return REFUSED(HEADER_TYPE);
	why = (answer ? check_clock : check_request_time)(get64(p + 1));
	if (why.reason)
		return why;
	if (answer) {
		k->client = get64(p + at);
		at += 8;
	}
	pad = get16(p + at);
	at += 2;
	if (n - at < pad)
		return REFUSED(HEADER_LENGTH);
	at += pad;
	pad = addr_get(p + at, n - at, &k->target);
	if (!pad)
		return REFUSED(ADDRESS);
	at += pad;
	k->payload = p + at;
	k->len = n - at;
	return ACCEPTED;
}

uint8_t *packet_make(const struct key *key, struct aead *a, bool answer,
		     uint64_t session, uint64_t id, uint64_t client,
		     const struct target *t, uint8_t *p, size_t *n)
{
	uint8_t address[ADDR_MAX], head[BLOCK], *q = p;
	size_t len = addr_put(address, t);
	uint16_t pad = t->addr.sin6_port == htons(53) ? padding(*n) : 0;

	q -= len;
	memcpy(q, address, len);
	q -= pad;
	memset(q, 0, pad);
	q -= 2;
	put16(q, pad);
	if (answer) {
		q -= 8;
		put64(q, client);
	}
	q -= 8;
	put64(q, wall());
	*--q = answer ? TO_CLIENT : TO_SERVER;
	put64(head, session);
	put64(head + 8, id);
	seal_with(a, head + 4, q, p + *n - q);
	q -= BLOCK;
	key_block(key->encrypt, head, q);
	*n += p - q + TAG;
	return q;
}

bool window_fits(const struct window *w, uint64_t id)
{
	const int words = WINDOW / 64 + 1;

	if (id == UINT64_MAX)
		return false; /* there is no next one */
	if (id >= w->next)
		return true;
	if (w->next - id > WINDOW)
		return false;
	return !(w->seen[id / 64 % words] >> id % 64 & 1);
}

/* One word more than the window has, so that the word being cleared is never
 * one that still counts.
 */
void window_add(struct window *w, uint64_t id)
{
	const int words = WINDOW / 64 + 1;
	uint64_t at, last;

	if (id >= w->next) {
		last = id / 64;
		at = w->next ? (w->next - 1) / 64 : 0;
		if (last - at > (uint64_t)words)
			at = last - words;
		while (at < last)
			w->seen[++at % words] = 0;
		w->next = id + 1;
	}
	w->seen[id / 64 % words] |= 1ull << id % 64;
}
