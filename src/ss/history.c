// SPDX-License-Identifier: GPL-2.0-or-later
/* Set-associative table of salts. A new salt replaces the oldest one in its
 * set, so lookups take constant time and memory use is limited to 1 MiB,
 * allocated as needed.
 */
#include <string.h>
#include <time.h>
#include "history.h"

#define SETS 4096
#define WAYS 16
/* Salts are random, so the first 96 bits are sufficient. */
#define PART 12

/* at: time of receipt in seconds since startup, starting from 1. 0 marks an
 * empty entry.
 */
struct entry {
	uint8_t salt[PART];
	uint32_t at;
};

struct set {
	struct entry entries[WAYS];
	uint32_t evicted; /* time of the last replaced salt */
};

static struct set sets[SETS];
static struct timespec start;

/* Seconds since startup, unaffected by changes to the system time. */
static uint32_t elapsed_s(void)
{
	struct timespec now;

	clock_gettime(CLOCK_BOOTTIME, &now);
	return now.tv_sec - start.tv_sec - (now.tv_nsec < start.tv_nsec);
}

void history_init(void)
{
	clock_gettime(CLOCK_BOOTTIME, &start);
}

struct past history_add(const uint8_t salt[SALT])
{
	struct set *s = &sets[(salt[0] << 8 | salt[1]) % SETS];
	struct entry *oldest = s->entries, *e;
	uint32_t now = elapsed_s() + 1;

	for (e = s->entries; e < s->entries + WAYS; e++) {
		if (e->at && !memcmp(e->salt, salt, PART))
			return (struct past){ true, now - e->at };
		if (e->at < oldest->at)
			oldest = e;
	}
	if (oldest->at)
		s->evicted = oldest->at;
	memcpy(oldest->salt, salt, PART);
	oldest->at = now;
	/* The time of the replaced salt is rounded down, so subtract one
	 * second.
	 */
	return (struct past){ false,
			      now > s->evicted ? now - 1 - s->evicted : 0 };
}

/* Addresses of clients, most recently used first, so that packets of an active
 * session find theirs immediately.
 */
#define USERS 256

struct user {
	const struct server *server;
	struct in6_addr addr;
	uint32_t at; /* time of last use, as in struct entry */
};

static struct user users[USERS];
static int nusers;
static uint32_t dropped; /* latest time of all removed addresses */

static void drop(int i)
{
	if (users[i].at > dropped)
		dropped = users[i].at;
	nusers--;
	memmove(users + i, users + i + 1, (nusers - i) * sizeof(*users));
}

struct past history_address(const struct server *s, const struct in6_addr *a)
{
	uint32_t now = elapsed_s() + 1;
	struct past past = { false, now > dropped ? now - 1 - dropped : 0 };
	int i;

	for (i = 0; i < nusers; i++) {
		if (users[i].server == s &&
		    IN6_ARE_ADDR_EQUAL(&users[i].addr, a)) {
			past = (struct past){ true, now - users[i].at };
			break;
		}
	}
	if (i == USERS)
		drop(--i);
	if (i == nusers)
		nusers++;
	memmove(users + 1, users, i * sizeof(*users));
	users[0] = (struct user){ s, *a, now };
	return past;
}

void history_drop_address(void)
{
	drop(0);
}
