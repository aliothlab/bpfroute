/* SPDX-License-Identifier: GPL-2.0-or-later */
/* BLAKE3 as far as SIP022 needs it: the derivation of a key from material that
 * fits into one block, which a key and its salt just do. Then all of it is two
 * calls of the compression function, and there is no tree.
 */
#ifndef BLAKE3_H
#define BLAKE3_H

#include <stddef.h>
#include <stdint.h>

#define BLAKE3_BLOCK 64

/* What a context, of at most one block, contributes: always the same. */
struct blake3_context {
	uint32_t words[8];
};

struct blake3_context blake3_context(const char *context);
/* n is at most BLAKE3_BLOCK. */
void blake3_derive(const struct blake3_context *c,
		   const uint8_t material[BLAKE3_BLOCK], size_t n,
		   uint8_t out[32]);

#endif
