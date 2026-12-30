/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Subset of BLAKE3 required by SIP022: key derivation from material that fits
 * into one block, which is sufficient for a key and a salt. This only needs two
 * calls of the compression function and no tree.
 */
#ifndef BLAKE3_H
#define BLAKE3_H

#include <stddef.h>
#include <stdint.h>

#define BLAKE3_BLOCK 64

/* Chaining value of a context string of at most one block, computed once. */
struct blake3_context {
	uint32_t words[8];
};

struct blake3_context blake3_context(const char *context);
/* n must not exceed BLAKE3_BLOCK. */
void blake3_derive(const struct blake3_context *c,
		   const uint8_t material[BLAKE3_BLOCK], size_t n,
		   uint8_t out[32]);

#endif
