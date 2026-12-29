// SPDX-License-Identifier: GPL-2.0-or-later
/* The names are those of the specification,
 * https://github.com/BLAKE3-team/BLAKE3-specs
 */
#include <endian.h>
#include <string.h>
#include "blake3.h"

enum {
	CHUNK_START = 1 << 0,
	CHUNK_END = 1 << 1,
	ROOT = 1 << 3,
	DERIVE_KEY_CONTEXT = 1 << 5,
	DERIVE_KEY_MATERIAL = 1 << 6,
};

static const uint32_t iv[8] = {
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

static const uint8_t permutation[16] = { 2, 6,	3,  10, 7, 0,  4,  13,
					 1, 11, 12, 5,	9, 14, 15, 8 };

static uint32_t rotr(uint32_t v, int n)
{
	return v >> n | v << (32 - n);
}

/* The words that a quarter of a round mixes: the columns, then the diagonals. */
static const uint8_t mixed[8][4] = {
	{ 0, 4, 8, 12 },  { 1, 5, 9, 13 },  { 2, 6, 10, 14 }, { 3, 7, 11, 15 },
	{ 0, 5, 10, 15 }, { 1, 6, 11, 12 }, { 2, 7, 8, 13 },  { 3, 4, 9, 14 },
};

static void mix(uint32_t s[16], const uint8_t at[4], uint32_t x, uint32_t y)
{
	uint32_t *a = &s[at[0]], *b = &s[at[1]], *c = &s[at[2]], *d = &s[at[3]];

	*a += *b + x;
	*d = rotr(*d ^ *a, 16);
	*c += *d;
	*b = rotr(*b ^ *c, 12);
	*a += *b + y;
	*d = rotr(*d ^ *a, 8);
	*c += *d;
	*b = rotr(*b ^ *c, 7);
}

/* The only block of the only chunk; words is replaced by what comes out. */
static void compress(uint32_t words[8], const uint8_t block[BLAKE3_BLOCK],
		     size_t n, uint32_t flags)
{
	uint32_t s[16], m[16], next[16];
	int i, round;

	memcpy(m, block, sizeof(m));
	for (i = 0; i < 16; i++)
		m[i] = le32toh(m[i]);
	memcpy(s, words, 32);
	memcpy(s + 8, iv, 16);
	s[12] = 0; /* the number of the chunk */
	s[13] = 0;
	s[14] = n;
	s[15] = flags | CHUNK_START | CHUNK_END | ROOT;
	for (round = 0; round < 7; round++) {
		for (i = 0; i < 8; i++)
			mix(s, mixed[i], m[2 * i], m[2 * i + 1]);
		for (i = 0; i < 16; i++)
			next[i] = m[permutation[i]];
		memcpy(m, next, sizeof(m));
	}
	for (i = 0; i < 8; i++)
		words[i] = s[i] ^ s[i + 8];
	explicit_bzero(s, sizeof(s));
	explicit_bzero(m, sizeof(m));
	explicit_bzero(next, sizeof(next));
}

struct blake3_context blake3_context(const char *context)
{
	uint8_t block[BLAKE3_BLOCK] = {};
	struct blake3_context c;
	size_t n = strlen(context);

	memcpy(block, context, n);
	memcpy(c.words, iv, sizeof(iv));
	compress(c.words, block, n, DERIVE_KEY_CONTEXT);
	return c;
}

void blake3_derive(const struct blake3_context *c,
		   const uint8_t material[BLAKE3_BLOCK], size_t n,
		   uint8_t out[32])
{
	uint32_t words[8];
	int i;

	memcpy(words, c->words, sizeof(words));
	compress(words, material, n, DERIVE_KEY_MATERIAL);
	for (i = 0; i < 8; i++)
		words[i] = htole32(words[i]);
	memcpy(out, words, sizeof(words));
	explicit_bzero(words, sizeof(words));
}
