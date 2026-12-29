// SPDX-License-Identifier: GPL-2.0-or-later
/* A salt has one set of places where it can be, and there takes that of the
 * oldest. So neither finding nor adding one depends on how many there are, and
 * the memory is bounded: 1 MiB, of which the kernel gives what is used.
 */
#include <string.h>
#include <time.h>
#include "history.h"

#define SETS 4096
#define WAYS 16
/* They are random: two that begin with the same 96 bits do not occur. */
#define PART 12

/* at: the second since the start, from 1; 0 is an empty place */
struct entry {
	uint8_t salt[PART];
	uint32_t at;
};

struct set {
	struct entry entries[WAYS];
	uint32_t evicted; /* at of the last one that lost its place */
};

static struct set sets[SETS];
static struct timespec start;

/* Whole seconds since the start, by a clock that nobody sets. */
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
	/* The evicted one came at any time within its second: one less is sure. */
	return (struct past){ false,
			      now > s->evicted ? now - 1 - s->evicted : 0 };
}

/* Where the keys are used from. The one that was used last is the first, so that
 * a packet of a session finds its address at once.
 */
#define USERS 256

struct user {
	const struct server *server;
	struct in6_addr addr;
	uint32_t at; /* the last time, as in struct entry */
};

static struct user users[USERS];
static int nusers;
static uint32_t dropped; /* the latest at of all that are no longer there */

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
