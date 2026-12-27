/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CACHE_H
#define CACHE_H

#include <stddef.h>
#include <time.h>
#include <linux/types.h>

#define CACHE_KEY 264
#define CACHE_ANSWER 4096

/* What the relay keeps of answers: one per outbound, question and the flags
 * of the query that change an answer, for as long as its records say and no
 * longer. Truncated answers and failures are not kept; that a name or a type
 * does not exist is kept for as long as the zone's SOA says.
 */
void cache_init(unsigned int answers);
void cache_clear(void);
size_t cache_key(const __u8 *q, size_t n, size_t end, __u8 *key, __u8 *flags,
		 size_t *room);
size_t cache_get(__u8 out, const __u8 *key, size_t key_len, __u8 flags,
		 size_t room, const __u8 *q, time_t now, __u8 *answer);
void cache_put(__u8 out, const __u8 *key, size_t key_len, __u8 flags,
	       const __u8 *answer, size_t n, time_t now);

#endif
