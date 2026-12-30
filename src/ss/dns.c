// SPDX-License-Identifier: GPL-2.0-or-later
/* Stub resolver for A and AAAA records, RFC 1035. It relies on the server for
 * recursion and CNAME resolution. TCP is not supported; a truncated response is
 * used as far as it goes.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include "dns.h"
#include "lib/container_of.h"
#include "lib/log.h"
#include "lib/loop.h"
#include "net.h"
#include "origin.h"

/* limits of resolv.conf(5) */
#define SYSTEM_MAX 3
#define TRIES 3
#define TRY_MS 2000

enum { A = 1, AAAA = 28 };
enum { NXDOMAIN = 3 };

struct lookup {
	struct watch w;
	struct timer timer;
	struct garbage garbage;
	int try;
	struct resolvers *from;
	bool declares;
	struct origin origin;
	uint8_t q[2][DNS_QUESTION_MAX]; /* AAAA, A */
	size_t qlen;
	bool got[2];
	uint8_t rcode[2];
	uint32_t ttl[2];
	struct in6_addr addrs[2][DNS_ADDRS / 2];
	int n[2];
	dns_done done;
	void *of;
};

static const char *resolv_conf;
static struct resolvers of_system;

static void lookup_again(struct timer *t);
static struct timers waiting = { .ms = TRY_MS, .fire = lookup_again };

static bool resolver_add(const char *s)
{
	struct sockaddr_in6 *a = &of_system.at[of_system.n];
	struct in_addr v4;

	*a = (struct sockaddr_in6){ .sin6_family = AF_INET6,
				    .sin6_port = htons(53) };
	if (inet_pton(AF_INET, s, &v4) == 1) {
		a->sin6_addr.s6_addr[10] = 0xff;
		a->sin6_addr.s6_addr[11] = 0xff;
		memcpy(a->sin6_addr.s6_addr + 12, &v4, 4);
	} else if (inet_pton(AF_INET6, s, &a->sin6_addr) != 1) {
		return false;
	}
	of_system.n++;
	return true;
}

/* Read again for each lookup, because the network may start later or change. */
static void resolvers_read(void)
{
	char line[256], addr[64];
	static struct stat had;
	struct stat st;
	FILE *f;

	if (stat(resolv_conf, &st) ||
	    (st.st_dev == had.st_dev && st.st_ino == had.st_ino &&
	     st.st_mtim.tv_sec == had.st_mtim.tv_sec &&
	     st.st_mtim.tv_nsec == had.st_mtim.tv_nsec))
		goto out;
	f = fopen(resolv_conf, "re");
	if (!f)
		goto out;
	had = st;
	of_system.n = 0;
	while (of_system.n < SYSTEM_MAX && fgets(line, sizeof(line), f))
		if (sscanf(line, "nameserver %63s", addr) == 1 &&
		    !resolver_add(addr))
			pr_warn("%s: invalid nameserver address '%s', ignoring",
				resolv_conf, addr);
	fclose(f);
out:
	/* default according to resolv.conf(5) */
	if (!of_system.n)
		resolver_add("127.0.0.1");
}

void dns_init(const char *path)
{
	resolv_conf = path;
	timers_add(&waiting);
}

size_t dns_question(uint8_t *p, uint16_t id, const char *name, uint16_t type)
{
	/* one question, recursion desired, one additional record: EDNS, RFC
	 * 6891
	 */
	static const uint8_t head[10] = { 1, 0, 0, 1, 0, 0, 0, 0, 0, 1 };
	static const uint8_t edns[11] = { 0, 0, 41, 1232 >> 8, 1232 & 0xff };
	uint8_t *q = p;
	size_t n;

	*q++ = id >> 8;
	*q++ = id;
	memcpy(q, head, sizeof(head));
	q += sizeof(head);
	while (*name) {
		n = strcspn(name, ".");
		*q++ = n;
		memcpy(q, name, n);
		q += n;
		name += n + (name[n] == '.');
	}
	*q++ = 0;
	*q++ = type >> 8;
	*q++ = type;
	*q++ = 0;
	*q++ = 1;
	memcpy(q, edns, sizeof(edns));
	return q + sizeof(edns) - p;
}

/* Position after the name at p, or NULL if it exceeds end. */
static const uint8_t *skip_name(const uint8_t *p, const uint8_t *end)
{
	while (p < end) {
		if (!*p)
			return p + 1;
		if (*p >= 0xc0)
			return end - p >= 2 ? p + 2 : NULL;
		p += 1 + *p;
	}
	return NULL;
}

static bool same_question(const uint8_t *p, const uint8_t *q, size_t n)
{
	size_t i;

	/* length bytes are below 64, so only letters are affected */
	for (i = 0; i < n; i++)
		if (p[i] != q[i] &&
		    ((p[i] ^ q[i]) != 0x20 || (p[i] | 0x20) < 'a' ||
		     (p[i] | 0x20) > 'z'))
			return false;
	return true;
}

/* TTL in seconds. Values with the highest bit set are treated as 0, RFC 2181
 * section 8.
 */
static uint32_t ttl_of(const uint8_t *p)
{
	uint32_t ttl;
	__be32 raw;

	memcpy(&raw, p, sizeof(raw));
	ttl = ntohl(raw);
	return ttl > INT32_MAX ? 0 : ttl;
}

int dns_answer(const uint8_t *p, size_t n, const uint8_t *q, size_t qlen,
	       struct dns_addrs *addrs)
{
	const uint8_t *at, *end = p + n;
	size_t question = qlen - 12 - 11;
	int found = 0, records;
	unsigned int type, len;
	struct in6_addr *to;
	uint32_t left;

	addrs->ttl = UINT32_MAX;
	if (n < 12 + question || memcmp(p, q, 2) || !(p[2] & 0x80) || p[4] ||
	    p[5] != 1 || !same_question(p + 12, q + 12, question))
		return -1;
	if (p[3] & 0xf)
		return 0;
	records = p[6] << 8 | p[7];
	at = p + 12 + question;
	while (records-- && found < addrs->max) {
		at = skip_name(at, end);
		if (!at || end - at < 10)
			break;
		type = at[0] << 8 | at[1];
		left = ttl_of(at + 4);
		len = at[8] << 8 | at[9];
		at += 10;
		if ((size_t)(end - at) < len)
			break;
		to = &addrs->to[found];
		if (type == A && len == 4) {
			memset(to, 0, 10);
			memset(to->s6_addr + 10, 0xff, 2);
			memcpy(to->s6_addr + 12, at, 4);
			found++;
		} else if (type == AAAA && len == 16) {
			memcpy(to, at, 16);
			found++;
		}
		if (left < addrs->ttl)
			addrs->ttl = left;
		at += len;
	}
	return found;
}

/* Whether there is a route, like the check in getaddrinfo(3). */
static bool reachable(const struct in6_addr *a)
{
	struct sockaddr_in6 to = { .sin6_family = AF_INET6,
				   .sin6_port = htons(9),
				   .sin6_addr = *a };
	int fd = net_socket(SOCK_DGRAM);
	bool ok = fd >= 0 && !connect(fd, (void *)&to, sizeof(to));

	if (fd >= 0)
		close(fd);
	return ok;
}

static bool resolver_failed(const struct lookup *l, int i)
{
	return l->got[i] && l->rcode[i] && l->rcode[i] != NXDOMAIN;
}

/* Start the next lookup with a resolver that responded, or after one that did
 * not. Servers in resolv.conf are always used in order.
 */
static void remember_resolver(const struct lookup *l, bool answered)
{
	if (l->from != &of_system)
		l->from->first =
			(l->from->first + l->try + !answered) % l->from->n;
}

static void lookup_finish(struct lookup *l)
{
	struct found f = { .ttl = UINT32_MAX };
	int first = 0, i;

	for (i = 0; i < 2; i++) {
		f.got[i] = l->got[i] && !resolver_failed(l, i);
		if (l->n[i] && l->ttl[i] < f.ttl)
			f.ttl = l->ttl[i];
	}
	if (resolver_failed(l, 0) || resolver_failed(l, 1))
		f.why = DNS_ERROR_RESOLVER;
	else if (!l->got[0] || !l->got[1])
		f.why = DNS_ERROR_NO_ANSWER;
	else if (l->rcode[0] || l->rcode[1])
		f.why = DNS_ERROR_NO_NAME;
	else
		f.why = DNS_ERROR_NO_ADDRESS;
	remember_resolver(l, f.got[0] || f.got[1]);

	/* IPv6 first if reachable, then alternating */
	if (!l->n[0] || (l->n[1] && !reachable(&l->addrs[0][0])))
		first = 1;
	for (i = 0; i < DNS_ADDRS / 2; i++) {
		if (i < l->n[first])
			f.addrs[f.n++] = l->addrs[first][i];
		if (i < l->n[!first])
			f.addrs[f.n++] = l->addrs[!first][i];
	}
	dns_cancel(l);
	l->done(l->of, &f);
}

static void answer_ready(struct watch *w, uint32_t events)
{
	struct lookup *l = container_of(w, struct lookup, w);
	uint8_t p[4096];
	ssize_t n;
	struct dns_addrs addrs;
	int i, found;

	(void)events;
	/* ignore ICMP errors and wait for the timeout */
	n = recv(w->fd, p, sizeof(p), MSG_DONTWAIT);
	if (n < 0)
		return;
	for (i = 0; i < 2; i++) {
		if (l->got[i])
			continue;
		addrs = (struct dns_addrs){ l->addrs[i], DNS_ADDRS / 2, 0 };
		found = dns_answer(p, n, l->q[i], l->qlen, &addrs);
		if (found < 0)
			continue;
		l->got[i] = true;
		l->rcode[i] = p[3] & 0xf;
		l->ttl[i] = addrs.ttl;
		l->n[i] = found;
	}
	if (l->got[0] && l->got[1])
		lookup_finish(l);
}

/* Each attempt uses a new socket and therefore a new source port. */
static bool ask(struct lookup *l)
{
	const struct resolvers *r = l->from;
	const struct sockaddr_in6 *to = &r->at[(r->first + l->try) % r->n];
	int i;

	watch_close(&l->w);
	l->w.fd = net_socket(SOCK_DGRAM);
	if (l->w.fd < 0) {
		pr_ratelimited(LOG_WARNING, "failed to create DNS socket: %s",
			       strerror(errno));
		return false;
	}
	if ((l->declares && !origin_declare(l->w.fd, &l->origin)) ||
	    (*r->outbound && !outbound_declare(l->w.fd, r->outbound)) ||
	    connect(l->w.fd, (void *)to, sizeof(*to)) ||
	    !watch_set(&l->w, EPOLLIN))
		return false;
	for (i = 0; i < 2; i++)
		if (!l->got[i])
			send(l->w.fd, l->q[i], l->qlen, 0);
	timer_set(&waiting, &l->timer);
	return true;
}

/* Try each resolver at least once, as some may be unreachable. */
static bool ask_next(struct lookup *l)
{
	int tries = l->from->n > TRIES ? l->from->n : TRIES;

	for (; l->try < tries; l->try++)
		if (ask(l))
			return true;
	return false;
}

static void lookup_again(struct timer *t)
{
	struct lookup *l = container_of(t, struct lookup, timer);

	/* continue with one family if the other times out */
	if (l->n[0] || l->n[1]) {
		lookup_finish(l);
		return;
	}
	l->try++;
	if (!ask_next(l)) {
		l->try--;
		lookup_finish(l);
	}
}

const char *dns_error_str(enum dns_error err)
{
	static const char *const text[] = {
#define DNS_ERROR(error_name, description) \
	[DNS_ERROR_##error_name] = description,
#include "dns_error_list.h"
	};

	return text[err];
}

struct lookup *dns_ask(const char *name, const struct origin *o,
		       struct resolvers *given, dns_done done, void *of)
{
	struct lookup *l = calloc(1, sizeof(*l));
	uint16_t id[2];

	if (!l)
		return NULL;
	if (!given)
		resolvers_read();
	random_bytes(id, sizeof(id));
	if (id[0] == id[1])
		id[1]++;
	l->w = (struct watch){ .fd = -1, .ready = answer_ready };
	l->from = given ? given : &of_system;
	if (o) {
		l->declares = true;
		l->origin = *o;
	}
	l->done = done;
	l->of = of;
	l->qlen = dns_question(l->q[0], id[0], name, AAAA);
	dns_question(l->q[1], id[1], name, A);
	if (ask_next(l))
		return l;
	dns_cancel(l);
	return NULL;
}

void dns_cancel(struct lookup *l)
{
	watch_close(&l->w);
	timer_stop(&waiting, &l->timer);
	loop_free(&l->garbage, l);
}
