/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CACHE_H
#define CACHE_H

#include <stddef.h>
#include <time.h>
#include <linux/types.h>

#define CACHE_KEY 264
#define CACHE_ANSWER 4096

/* Cache key. room: maximum response size the client accepts. */
struct cache_key {
	__u8 question[CACHE_KEY];
	size_t len; /* 0: not cached */
	size_t room;
	__u8 out;
	__u8 flags;
};

/* Response cache of the relay. An entry depends on the outbound, the question
 * and the flags that affect the response, and expires with its lowest TTL.
 * Truncated responses and failures are not cached. Negative responses are
 * cached according to the SOA record.
 */
void cache_init(unsigned int answers);
void cache_clear(void);
void cache_key(struct cache_key *key, const __u8 *q, size_t n, size_t end);
size_t cache_get(const struct cache_key *key, const __u8 *q, time_t now,
		 __u8 *answer);
void cache_put(const struct cache_key *key, const __u8 *answer, size_t n,
	       time_t now);

#endif
