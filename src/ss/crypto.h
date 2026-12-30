/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 2022-blake3-aes-256-gcm, the only supported method. */
#ifndef CRYPTO_H
#define CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

#define KEY 32
#define SALT 32
#define TAG 16
#define BLOCK 16
#define NONCE 12

struct key {
	uint8_t raw[KEY];
	EVP_CIPHER_CTX *encrypt, *decrypt; /* single AES block */
};

struct aead {
	EVP_CIPHER_CTX *ctx;
	uint64_t n; /* number of messages, used as the nonce of a stream */
};

void crypto_init(void);
void random_bytes(void *p, size_t n);

/* Returns false if this is not the Base64 encoding of 32 bytes. */
bool key_set(struct key *k, const char *base64, size_t n);
void key_block(EVP_CIPHER_CTX *ctx, const uint8_t in[BLOCK],
	       uint8_t out[BLOCK]);

/* Prepare a context for one direction. Returns false if out of memory. */
bool aead_open(struct aead *a, const struct key *k, const void *salt, size_t n,
	       bool encrypt);
void aead_close(struct aead *a);

/* Encrypt in place and write the tag after the n bytes. */
void seal_with(struct aead *a, const uint8_t nonce[NONCE], uint8_t *p,
	       size_t n);
bool unseal_with(struct aead *a, const uint8_t nonce[NONCE], uint8_t *p,
		 size_t n);
/* The same with the nonce of a stream, which is incremented. */
void seal(struct aead *a, uint8_t *p, size_t n);
bool unseal(struct aead *a, uint8_t *p, size_t n);

#endif
