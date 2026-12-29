// SPDX-License-Identifier: GPL-2.0-or-later
#define pr_fmt(...) "crypto: " __VA_ARGS__
#include <endian.h>
#include <errno.h>
#include <string.h>
#include <sys/random.h>
#include <openssl/crypto.h>
#include "blake3.h"
#include "crypto.h"
#include "lib/log.h"

static struct evp_cipher_st *gcm, *ecb;
static struct blake3_context subkey;

/* Fetch the ciphers once, because this is slow. */
void crypto_init(void)
{
	gcm = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
	ecb = EVP_CIPHER_fetch(NULL, "AES-256-ECB", NULL);
	if (!gcm || !ecb)
		die("libcrypto has no AES-256-GCM");
	subkey = blake3_context("shadowsocks 2022 session subkey");
}

void random_bytes(void *p, size_t n)
{
	/* requests of up to 256 bytes are never truncated, getrandom(2) */
	if (getrandom(p, n, 0) != (ssize_t)n)
		die("getrandom: %s", strerror(errno));
}

/* n must not exceed SALT. */
static void derive(const struct key *k, const void *salt, size_t n,
		   uint8_t out[KEY])
{
	uint8_t material[BLAKE3_BLOCK] = {};

	memcpy(material, k->raw, KEY);
	memcpy(material + KEY, salt, n);
	blake3_derive(&subkey, material, KEY + n, out);
	OPENSSL_cleanse(material, sizeof(material));
}

static EVP_CIPHER_CTX *block_cipher(const uint8_t key[KEY], bool encrypt)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

	if (!ctx || !EVP_CipherInit_ex2(ctx, ecb, key, NULL, encrypt, NULL) ||
	    !EVP_CIPHER_CTX_set_padding(ctx, 0))
		die("out of memory");
	return ctx;
}

bool key_set(struct key *k, const char *base64, size_t n)
{
	/* 32 bytes are encoded as 44 characters, the last of which is '=' */
	uint8_t raw[KEY + 1], again[45];

	if (n != 44 ||
	    EVP_DecodeBlock(raw, (const uint8_t *)base64, n) != KEY + 1)
		return false;
	EVP_EncodeBlock(again, raw, KEY);
	if (memcmp(again, base64, n))
		return false;
	memcpy(k->raw, raw, KEY);
	OPENSSL_cleanse(raw, sizeof(raw));
	OPENSSL_cleanse(again, sizeof(again));
	k->encrypt = block_cipher(k->raw, true);
	k->decrypt = block_cipher(k->raw, false);
	return true;
}

void key_block(EVP_CIPHER_CTX *ctx, const uint8_t in[BLOCK], uint8_t out[BLOCK])
{
	int n;

	if (!EVP_CipherUpdate(ctx, out, &n, in, BLOCK) || n != BLOCK)
		die("AES failed");
}

bool aead_open(struct aead *a, const struct key *k, const void *salt, size_t n,
	       bool encrypt)
{
	uint8_t sub[KEY];
	bool ok;

	derive(k, salt, n, sub);
	a->n = 0;
	a->ctx = EVP_CIPHER_CTX_new();
	ok = a->ctx &&
	     EVP_CipherInit_ex2(a->ctx, gcm, sub, NULL, encrypt, NULL);
	OPENSSL_cleanse(sub, sizeof(sub));
	if (!ok)
		aead_close(a);
	return ok;
}

void aead_close(struct aead *a)
{
	EVP_CIPHER_CTX_free(a->ctx);
	a->ctx = NULL;
}

void seal_with(struct aead *a, const uint8_t nonce[NONCE], uint8_t *p, size_t n)
{
	int len;

	if (!EVP_CipherInit_ex2(a->ctx, NULL, NULL, nonce, -1, NULL) ||
	    !EVP_CipherUpdate(a->ctx, p, &len, p, n) ||
	    !EVP_CipherFinal_ex(a->ctx, p + n, &len) ||
	    !EVP_CIPHER_CTX_ctrl(a->ctx, EVP_CTRL_AEAD_GET_TAG, TAG, p + n))
		die("AES-GCM failed");
}

bool unseal_with(struct aead *a, const uint8_t nonce[NONCE], uint8_t *p,
		 size_t n)
{
	int len;

	return EVP_CipherInit_ex2(a->ctx, NULL, NULL, nonce, -1, NULL) &&
	       EVP_CipherUpdate(a->ctx, p, &len, p, n) &&
	       EVP_CIPHER_CTX_ctrl(a->ctx, EVP_CTRL_AEAD_SET_TAG, TAG, p + n) &&
	       EVP_CipherFinal_ex(a->ctx, p + n, &len) > 0;
}

static void count(struct aead *a, uint8_t nonce[NONCE])
{
	uint64_t n = htole64(a->n++);

	memset(nonce, 0, NONCE);
	memcpy(nonce, &n, sizeof(n));
}

void seal(struct aead *a, uint8_t *p, size_t n)
{
	uint8_t nonce[NONCE];

	count(a, nonce);
	seal_with(a, nonce, p, n);
}

bool unseal(struct aead *a, uint8_t *p, size_t n)
{
	uint8_t nonce[NONCE];

	count(a, nonce);
	return unseal_with(a, nonce, p, n);
}
