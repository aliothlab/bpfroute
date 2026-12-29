// SPDX-License-Identifier: GPL-2.0-or-later
/* What comes from the network and is read before or after it was decrypted. The
 * fuzzer cannot make a valid tag, so what it says is encrypted here first. The
 * first byte tells which part it is for.
 */
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <endian.h>
#include "../../src/ss/dns.h"
#include "../../src/ss/proto.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static struct key key;
static struct aead seals, opens;
static const uint8_t salt[SALT] = { 1 };

static void check(bool good)
{
	if (!good)
		abort();
}

/* Whether what was read can be used by those who get it. */
static void check_target(const struct target *t)
{
	uint8_t p[ADDR_MAX];
	struct target again;
	size_t n;

	check(memchr(t->name, 0, sizeof(t->name)) && t->addr.sin6_port);
	n = addr_put(p, t);
	check(n <= sizeof(p) && addr_get(p, n, &again) == n &&
	      !strcmp(t->name, again.name) &&
	      !memcmp(&t->addr, &again.addr, sizeof(t->addr)));
	if (t->name[0]) {
		uint8_t q[DNS_QUESTION_MAX];

		check(dns_question(q, 1, t->name, 1) <= sizeof(q));
	}
}

/* On the heap, as long as it is and no longer. */
static uint8_t *copy(const uint8_t *data, size_t size, size_t before,
		     size_t behind)
{
	uint8_t *p = malloc(before + size + behind);

	check(p);
	memcpy(p + before, data, size);
	return p;
}

static void put_time(uint8_t *p)
{
	uint64_t now = htobe64(time(NULL));

	memcpy(p, &now, sizeof(now));
}

static void fuzz_first(const uint8_t *data, size_t size)
{
	uint8_t p[REQUEST_FIRST];
	struct request r;
	struct aead a;

	if (size < REQUEST_FIXED)
		return;
	memcpy(p, salt, SALT);
	memcpy(p + SALT, data, REQUEST_FIXED);
	if (data[0] & 1)
		put_time(p + SALT + 1);
	aead_open(&a, &key, salt, SALT, true);
	seal(&a, p + SALT, REQUEST_FIXED);
	aead_close(&a);
	check(request_first(&key, p, &r).reason || r.rest <= CHUNK_MAX);
	aead_close(&r.aead);
}

static void fuzz_second(const uint8_t *data, size_t size)
{
	uint8_t *p = copy(data, size, 0, TAG), *payload;
	struct request r = { .aead = opens, .rest = size };
	struct target t;
	size_t len;

	seals.n = 1;
	r.aead.n = 1;
	seal(&seals, p, size);
	if (!request_second(&r, p, &t, &payload, &len).reason) {
		check(payload >= p && payload + len == p + size);
		check_target(&t);
	}
	free(p);
}

static void fuzz_packet(const uint8_t *data, size_t size, bool answer)
{
	static const uint8_t head[BLOCK] = { 9, 9 };
	uint8_t *p = copy(data, size, BLOCK, TAG);
	struct packet k;

	key_block(key.encrypt, head, p);
	if (size > 9 && data[0] < 2)
		put_time(p + BLOCK + 1);
	seal_with(&seals, head + 4, p + BLOCK, size);
	check(!packet_head(&key, p, BLOCK + size + TAG, &k).reason);
	if (!packet_body(&opens, answer, p, BLOCK + size + TAG, &k).reason) {
		check(k.payload + k.len == p + BLOCK + size);
		check_target(&k.target);
	}
	free(p);
}

static void fuzz_response(const uint8_t *data, size_t size)
{
	uint8_t p[RESPONSE_FIRST];
	struct aead a;
	size_t next;

	if (size < RESPONSE_FIXED)
		return;
	memcpy(p, salt, SALT);
	memcpy(p + SALT, data, RESPONSE_FIXED);
	if (data[0] & 1)
		put_time(p + SALT + 1);
	aead_open(&a, &key, salt, SALT, true);
	seal(&a, p + SALT, RESPONSE_FIXED);
	aead_close(&a);
	check(response_first(&key, salt, &a, p, &next).reason ||
	      next <= CHUNK_MAX);
	aead_close(&a);
}

static void fuzz_dns(const uint8_t *data, size_t size)
{
	uint8_t q[DNS_QUESTION_MAX], *p = copy(data, size, 0, 0);
	struct in6_addr a[DNS_ADDRS];
	size_t qlen = dns_question(q, 0x3131, "a.tt", 1);
	struct dns_addrs addrs = { a, DNS_ADDRS, 0 };
	int n;

	/* most of the time it is an answer to the question */
	if (size > qlen && data[0] == 0x31) {
		memcpy(p, q, 2);
		p[2] = 0x81;
		memcpy(p + 4, q + 4, 2);
		memcpy(p + 12, q + 12, qlen - 12 - 11);
	}
	n = dns_answer(p, size, q, qlen, &addrs);
	check(n >= -1 && n <= DNS_ADDRS);
	free(p);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!key.encrypt) {
		crypto_init();
		check(key_set(
			&key,
			"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", 44));
		aead_open(&seals, &key, salt, SALT, true);
		aead_open(&opens, &key, salt, SALT, false);
	}
	if (!size)
		return 0;
	switch (data[0] % 6) {
	case 0:
		fuzz_first(data + 1, size - 1);
		break;
	case 1:
		fuzz_second(data + 1, size - 1);
		break;
	case 2:
		fuzz_packet(data + 1, size - 1, false);
		break;
	case 3:
		fuzz_packet(data + 1, size - 1, true);
		break;
	case 4:
		fuzz_response(data + 1, size - 1);
		break;
	case 5:
		fuzz_dns(data + 1, size - 1);
		break;
	default:
		break;
	}
	return 0;
}
