// SPDX-License-Identifier: GPL-2.0-or-later
#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include "dns.h"
#include "lib/container_of.h"
#include "lib/log.h"
#include "lib/loop.h"
#include "net.h"
#include "where.h"

/* Limits for the TTL, RFC 1035 3.2.1. The minimum is the time a stale record
 * may be used, RFC 8767 section 5. The maximum limits how long a forged record
 * can be used.
 */
#define FRESH_MIN 30
#define FRESH_MAX 300
/* Delay after a failure, doubled each time, RFC 9520 3.2 and RFC 8767 section
 * 5.
 */
#define AGAIN_MIN 1000
#define AGAIN_MAX 30000
/* The network may not be ready yet, so only log a warning after this time. */
#define QUIET_MS 30000

enum { V6, V4, KINDS };

struct place {
	struct client *client;
	struct in6_addr known[KINDS]; /* zero if unknown */
	bool asks;
	struct lookup *lookup;
	struct timers clock; /* separate queue, because the timeouts differ */
	struct timer timer;
	int64_t due; /* according to CLOCK_BOOTTIME */
	int64_t failing, failed; /* time of the first and the last failure */
	int64_t next,
		pause; /* time of the next retry, and the delay after it */
	bool warned;
	struct waiter *waiting;
};

static void (*server_moved)(const struct client *c);

static int64_t since_boot(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_BOOTTIME, &ts);
	return ts.tv_sec * 1000ll + ts.tv_nsec / 1000000;
}

static const char *text(const struct in6_addr *a, char s[INET6_ADDRSTRLEN])
{
	if (IN6_IS_ADDR_V4MAPPED(a))
		return inet_ntop(AF_INET, a->s6_addr + 12, s, INET6_ADDRSTRLEN);
	return inet_ntop(AF_INET6, a, s, INET6_ADDRSTRLEN);
}

static bool there(const struct in6_addr *a)
{
	return !IN6_IS_ADDR_UNSPECIFIED(a);
}

static void ask_in(struct place *p, int64_t ms)
{
	p->clock.ms = ms;
	p->due = since_boot() + ms;
	timer_set(&p->clock, &p->timer);
}

static void wake(struct place *p)
{
	struct waiter *w;

	while ((w = p->waiting)) {
		p->waiting = w->next;
		w->ready(w);
	}
}

/* Set new addresses. TCP connections are not affected, UDP sessions switch to
 * the new address.
 */
static bool now_at(struct place *p, const struct in6_addr now[KINDS])
{
	if (!memcmp(p->known, now, sizeof(p->known)))
		return false;
	memcpy(p->known, now, sizeof(p->known));
	if (server_moved)
		server_moved(p->client);
	return true;
}

static void lookup_failed(struct place *p, enum dns_error why)
{
	const struct client *c = p->client;
	char s[INET6_ADDRSTRLEN];

	p->failed = loop_now();
	if (!p->warned && p->failed - p->failing >= QUIET_MS) {
		p->warned = true;
		client_log(LOG_WARNING, c,
			   "failed to resolve server %s: %s%s%s", c->host,
			   dns_error_str(why),
			   where_known(c) ? ", keeping " : "",
			   where_known(c) ? text(&c->server.sin6_addr, s) : "");
	}
	/* a lookup triggered by a connection does not postpone the next retry
	 */
	if (p->next <= p->failed) {
		p->next = p->failed + p->pause;
		p->pause *= 2;
		if (p->pause > AGAIN_MAX)
			p->pause = AGAIN_MAX;
	} else if (p->next < p->failed + AGAIN_MIN) {
		p->next = p->failed + AGAIN_MIN;
	}
	ask_in(p, p->next - p->failed);
	wake(p);
}

/* Keep the current address if it is still in the response, because servers with
 * several addresses may return them in any order.
 */
static bool choose(const struct found *f, int kind, struct in6_addr *a)
{
	const struct in6_addr *first = NULL;
	bool want_v4 = kind != V6;
	int i;

	for (i = 0; i < f->n; i++) {
		if (IN6_IS_ADDR_V4MAPPED(&f->addrs[i]) != want_v4 ||
		    net_inside(&f->addrs[i]))
			continue;
		if (IN6_ARE_ADDR_EQUAL(&f->addrs[i], a))
			return true;
		if (!first)
			first = &f->addrs[i];
	}
	*a = first ? *first : in6addr_any;
	return first;
}

static void answered(void *of, const struct found *f)
{
	struct place *p = of;
	const struct client *c = p->client;
	char a[INET6_ADDRSTRLEN], b[INET6_ADDRSTRLEN];
	struct in6_addr now[KINDS];
	bool any = false, moved;
	uint32_t left = f->ttl;
	int i;

	p->lookup = NULL;
	memcpy(now, p->known, sizeof(now));
	for (i = 0; i < KINDS; i++)
		if (f->got[i])
			any |= choose(f, i, &now[i]);
	if (!any) {
		lookup_failed(p, f->n ? DNS_ERROR_NOT_USABLE : f->why);
		return;
	}
	moved = now_at(p, now);
	if (moved || p->warned)
		client_log(LOG_INFO, c, "server %s resolved to %s%s%s", c->host,
			   text(there(&now[V6]) ? &now[V6] : &now[V4], a),
			   there(&now[V6]) && there(&now[V4]) ? ", " : "",
			   there(&now[V6]) && there(&now[V4]) ?
				   text(&now[V4], b) :
				   "");
	p->warned = false;
	p->pause = AGAIN_MIN;
	p->failing = 0;
	p->failed = 0;
	p->next = 0;
	if (left < FRESH_MIN)
		left = FRESH_MIN;
	if (left > FRESH_MAX)
		left = FRESH_MAX;
	ask_in(p, left * 1000);
	wake(p);
}

static void ask(struct timer *t)
{
	struct place *p = container_of(t, struct place, timer);

	if (!p->failing)
		p->failing = loop_now();
	p->lookup = dns_ask(p->client->host, NULL, &p->client->resolvers,
			    answered, p);
	if (!p->lookup)
		lookup_failed(p, DNS_ERROR_UNREACHABLE);
}

/* Look up the name now, but not within AGAIN_MIN after the last failure. */
static void ask_soon(struct place *p)
{
	int64_t wait = p->failed ? p->failed + AGAIN_MIN - loop_now() : 0;

	if (p->asks && !p->lookup)
		ask_in(p, wait > 0 ? wait : 0);
}

bool where_known(const struct client *c)
{
	return there(&c->place->known[V6]) || there(&c->place->known[V4]);
}

bool where_holds(const struct client *c, const struct in6_addr *addr)
{
	return IN6_ARE_ADDR_EQUAL(addr, &c->place->known[V6]) ||
	       IN6_ARE_ADDR_EQUAL(addr, &c->place->known[V4]);
}

void where_ask(const struct client *c, struct waiter *w)
{
	struct place *p = c->place;

	if (w) {
		w->next = p->waiting;
		p->waiting = w;
	}
	ask_soon(p);
}

bool where_connect(const struct client *c, int fd, struct in6_addr *to)
{
	struct place *p = c->place;
	struct sockaddr_in6 *at = &p->client->server;
	int i;

	/* the timer does not advance during suspend */
	if (p->timer.at && since_boot() > p->due)
		ask_soon(p);
	errno = EDESTADDRREQ;
	for (i = 0; i < KINDS; i++) {
		if (!there(&p->known[i]))
			continue;
		at->sin6_addr = p->known[i];
		if (!connect(fd, (const void *)at, sizeof(*at)) ||
		    errno == EINPROGRESS) {
			if (to)
				*to = p->known[i];
			return true;
		}
	}
	return false;
}

void where_told(struct client *c, const struct in6_addr *addr)
{
	struct place *p = c->place;
	struct in6_addr now[KINDS] = {};

	if (there(addr)) {
		now[IN6_IS_ADDR_V4MAPPED(addr) ? V4 : V6] = *addr;
		p->asks = false;
		if (p->lookup)
			dns_cancel(p->lookup);
		p->lookup = NULL;
		timer_stop(&p->clock, &p->timer);
		now_at(p, now);
		wake(p);
	} else if (!p->asks && c->resolvers.n) {
		p->asks = true;
		p->warned = false;
		p->pause = AGAIN_MIN;
		p->failing = 0;
		p->failed = 0;
		p->next = 0;
		ask_soon(p);
	}
}

void where_notify(void (*moved)(const struct client *c))
{
	server_moved = moved;
}

void where_init(void)
{
	struct place *p;
	int i;

	for (i = 0; i < conf.nclients; i++) {
		/* never freed */
		p = calloc(1, sizeof(*p));
		if (!p)
			die("out of memory");
		p->client = &conf.clients[i];
		p->client->place = p;
		p->clock.fire = ask;
		timers_add(&p->clock);
		where_told(p->client, &p->client->server.sin6_addr);
	}
}
