/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What stands on the wire, SIP022. Nothing here touches a socket. */
#ifndef PROTO_H
#define PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <netinet/in.h>
#include "crypto.h"

#define NAME_MAX_LEN 253
#define CHUNK_MAX 0xffff
#define CHUNK_HEAD (2 + TAG)
#define ADDR_MAX (1 + 1 + 255 + 2)
#define PAD_MAX 900
#define TS_MAX 30

/* salt, and the header whose length is known */
#define REQUEST_FIXED (1 + 8 + 2)
#define REQUEST_FIRST (SALT + REQUEST_FIXED + TAG)
#define RESPONSE_FIXED (1 + 8 + SALT + 2)
#define RESPONSE_FIRST (SALT + RESPONSE_FIXED + TAG)
/* a request without its payload */
#define REQUEST_MAX (REQUEST_FIRST + ADDR_MAX + 2 + PAD_MAX + TAG)

/* the most that stands before and behind the payload of a packet */
#define PACKET_HEAD_MAX (BLOCK + 1 + 8 + 8 + 2 + PAD_MAX + ADDR_MAX)

/* IPv4 is kept as ::ffff:0:0/96. The port is in addr even if there is a name.
 */
struct target {
	char name[NAME_MAX_LEN + 1]; /* empty: there is only the address */
	struct sockaddr_in6 addr;
};

struct request {
	struct aead aead;
	uint8_t salt[SALT];
	size_t rest; /* length of what comes next, without its tag */
};

struct packet {
	uint8_t head[BLOCK]; /* session and packet */
	uint64_t session, id;
	uint64_t client; /* in an answer: whose it is */
	struct target target;
	uint8_t *payload;
	size_t len;
};

/* Why something was refused, for the log; NULL if it was not. */
typedef const char *refusal;

/* How long to know a salt. Two seconds more than it can be in time: that is
 * counted in whole ones, and a clock set back by less than one goes unnoticed.
 */
#define REMEMBER_MS ((2 * TS_MAX + 2) * 1000)

/* record: a file that outlives a server and is not of another one, or -1 */
void fresh_init(int record);

/* Whether it can be asked for: without a dot at its end. */
bool name_good(const char *s);

size_t addr_put(uint8_t *p, const struct target *t);
/* How long the address is; 0 if it is none. */
size_t addr_get(const uint8_t *p, size_t n, struct target *t);

/* p holds REQUEST_FIRST bytes. */
refusal request_first(const struct key *key, uint8_t *p, struct request *r);
/* p holds r->rest bytes and their tag. */
refusal request_second(struct request *r, uint8_t *p, struct target *t,
		       uint8_t **payload, size_t *len);
/* The payload is copied; it has to be at most REQUEST_PAYLOAD_MAX. Returns the
 * length, 0 if there is no memory.
 */
#define REQUEST_PAYLOAD_MAX (CHUNK_MAX - ADDR_MAX - 2 - PAD_MAX)
size_t request_make(const struct key *key, struct aead *a,
		    const struct target *t, const void *payload, size_t len,
		    uint8_t salt[SALT], uint8_t *out);

/* p holds RESPONSE_FIRST bytes. */
refusal response_first(const struct key *key, const uint8_t request[SALT],
		       struct aead *a, uint8_t *p, size_t *next);
/* The header for a chunk of len bytes, RESPONSE_FIRST bytes long. */
bool response_make(const struct key *key, const uint8_t request[SALT],
		   struct aead *a, size_t len, uint8_t *out);

/* A packet is opened in three steps, so that a session that is known already
 * does not need new keys: head, then the body with an aead, then its fields.
 */
refusal packet_head(const struct key *key, const uint8_t *p, size_t n,
		    struct packet *k);
refusal packet_body(struct aead *a, bool answer, uint8_t *p, size_t n,
		    struct packet *k);
/* Writes what stands before the payload at p, which has PACKET_HEAD_MAX bytes
 * of room before it and TAG behind, and encrypts. Returns where it begins.
 */
uint8_t *packet_make(const struct key *key, struct aead *a, bool answer,
		     uint64_t session, uint64_t id, uint64_t client,
		     const struct target *t, uint8_t *p, size_t *n);

/* Which packets of a session have been there, RFC 6479. */
#define WINDOW 2048
struct window {
	uint64_t next; /* one more than the highest */
	uint64_t seen[WINDOW / 64 + 1];
};
bool window_fits(const struct window *w, uint64_t id);
void window_add(struct window *w, uint64_t id);

#endif
