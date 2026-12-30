/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Encoding and decoding of the protocol, SIP022. Does no I/O. */
#ifndef PROTO_H
#define PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <netinet/in.h>
#include <sys/uio.h>
#include "crypto.h"
#include "refusal.h"

#define NAME_MAX_LEN 253
#define CHUNK_MAX 0xffff
#define CHUNK_HEAD (2 + TAG)
#define ADDR_MAX (1 + 1 + 255 + 2)
#define PAD_MAX 900
#define TS_MAX 30

/* salt and fixed-length header */
#define REQUEST_FIXED (1 + 8 + 2)
#define REQUEST_FIRST (SALT + REQUEST_FIXED + TAG)
#define RESPONSE_FIXED (1 + 8 + SALT + 2)
#define RESPONSE_FIRST (SALT + RESPONSE_FIXED + TAG)
/* request without payload */
#define REQUEST_MAX (REQUEST_FIRST + ADDR_MAX + 2 + PAD_MAX + TAG)

/* maximum overhead before and after the payload of a packet */
#define PACKET_HEAD_MAX (BLOCK + 1 + 8 + 8 + 2 + PAD_MAX + ADDR_MAX)

/* IPv4 addresses are mapped to ::ffff:0:0/96. The port is in addr even if name
 * is used.
 */
struct target {
	char name[NAME_MAX_LEN + 1]; /* empty if the target is an address */
	struct sockaddr_in6 addr;
};

struct request {
	struct aead aead;
	uint8_t salt[SALT];
	size_t rest; /* length of the next part, without its tag */
};

struct packet {
	uint8_t head[BLOCK]; /* session ID and packet ID */
	uint64_t session, id;
	uint64_t client; /* client session ID in a response */
	struct target target;
	uint8_t *payload;
	size_t len;
};

/* Time to remember a salt. Two seconds longer than a timestamp is valid,
 * because timestamps are in whole seconds and the clock may be set back by less
 * than one second without being noticed.
 */
#define REMEMBER_MS ((2 * TS_MAX + 2) * 1000)

/* record: file with the latest timestamp, which survives restarts, or -1 */
void fresh_init(int record);

/* Whether this is a valid domain name, without trailing dot. */
bool name_good(const char *s);

size_t addr_put(uint8_t *p, const struct target *t);
/* Parse an address. Returns its length, or 0 if it is invalid. */
size_t addr_get(const uint8_t *p, size_t n, struct target *t);

/* p must contain REQUEST_FIRST bytes. */
struct refusal request_first(const struct key *key, uint8_t *p,
			     struct request *r);
/* p must contain r->rest bytes and a tag. */
struct refusal request_second(struct request *r, uint8_t *p, struct target *t,
			      uint8_t **payload, size_t *len);
/* Create a request. The payload is copied and must not exceed
 * REQUEST_PAYLOAD_MAX. The salt is stored at the start of out. Returns the
 * length, or 0 if out of memory.
 */
#define REQUEST_PAYLOAD_MAX (CHUNK_MAX - ADDR_MAX - 2 - PAD_MAX)
size_t request_make(const struct key *key, struct aead *a,
		    const struct target *t, struct iovec payload, uint8_t *out);

/* p must contain RESPONSE_FIRST bytes. */
struct refusal response_first(const struct key *key,
			      const uint8_t request[SALT], struct aead *a,
			      uint8_t *p, size_t *next);
/* Create the header for a first chunk of len bytes. Writes RESPONSE_FIRST
 * bytes.
 */
bool response_make(const struct key *key, const uint8_t request[SALT],
		   struct aead *a, size_t len, uint8_t *out);

/* A packet is decrypted in three steps, so that known sessions can reuse their
 * keys: the separate header, the body, and the fields of the body.
 */
struct refusal packet_head(const struct key *key, const uint8_t *p, size_t n,
			   struct packet *k);
struct refusal packet_body(struct aead *a, bool answer, uint8_t *p, size_t n,
			   struct packet *k);
/* Write the headers before the payload of k and encrypt the packet. The payload
 * needs PACKET_HEAD_MAX bytes of space before it and TAG bytes after it. All
 * fields of k except head must be set.
 */
struct iovec packet_make(const struct key *key, struct aead *a, bool answer,
			 const struct packet *k);

/* Sliding window for packet IDs, RFC 6479. */
#define WINDOW 2048
struct window {
	uint64_t next; /* highest packet ID plus one */
	uint64_t seen[WINDOW / 64 + 1];
};

bool window_fits(const struct window *w, uint64_t id);
void window_add(struct window *w, uint64_t id);

#endif
