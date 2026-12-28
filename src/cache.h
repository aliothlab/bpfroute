/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CACHE_H
#define CACHE_H

#include <stddef.h>
#include <time.h>
#include <linux/types.h>
#include "bpf/abi.h"

#define CACHE_KEY 264
#define CACHE_ANSWER 4096

/* Whose answers. An outbound whose queries go where they were sent has those of
 * many networks: one resolver may say other things than the next, or be another
 * behind the same address.
 */
struct cache_of {
	struct endpoint to; /* zero if the outbound has resolvers of its own */
	__u32 mark;
	__u32 out;
};

/* What an answer is kept under. room: the largest answer its sender takes. */
struct cache_key {
	__u8 question[CACHE_KEY];
	size_t len; /* 0: this answer is not kept */
	size_t room;
	struct cache_of of;
	__u8 flags;
};

/* What the relay keeps of answers: one per cache_of, question and the flags
 * of the query that change an answer, for as long as its records say and no
 * longer. Truncated answers and failures are not kept; that a name or a type
 * does not exist is kept for as long as the zone's SOA says.
 */
void cache_init(unsigned int answers);
void cache_clear(void);
void cache_key(struct cache_key *key, const __u8 *q, size_t n, size_t end);
size_t cache_get(const struct cache_key *key, const __u8 *q, time_t now,
		 __u8 *answer);
void cache_put(const struct cache_key *key, const __u8 *answer, size_t n,
	       time_t now);

#endif
