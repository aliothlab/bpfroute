// SPDX-License-Identifier: GPL-2.0-or-later
/* resolve [NAME ADDRESS RESOLVERS]...: the addresses of each name, a line each
 * as hosts(5) has it, and first the one to go to: ADDRESS if it is still among
 * them, but only one that this network has a way to. RESOLVERS: "ADDRESS PORT
 * ..." of those to ask, or empty for those of the network.
 *
 * Which resolvers a network has is known to netd alone. The C library of the
 * phone asks it, one that is linked in does not. So this is a program of its
 * own, the only one that is linked when it runs. It ends with 0 only if all
 * were found.
 */
#define pr_fmt(...) "names: " __VA_ARGS__
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <resolv.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include "lib/compiler.h"
#include "lib/log.h"

#define MOST 16
/* A query over UDP is sent so many times, each has so long; then one over TCP,
 * for which all have so long. Together that is less than trial.c waits.
 */
#define TIMES 2
#define WITHIN 1000 /* ms */
#define TCP_WITHIN 1500

union address {
	struct sockaddr any;
	struct sockaddr_in v4;
	struct sockaddr_in6 v6;
};

struct found {
	union address a[MOST];
	size_t n;
};

static const char *text(const union address *a)
{
	static char s[INET6_ADDRSTRLEN];
	const void *at = a->any.sa_family == AF_INET ?
				 (const void *)&a->v4.sin_addr :
				 &a->v6.sin6_addr;

	return inet_ntop(a->any.sa_family, at, s, sizeof(s)) ?: "";
}

static socklen_t length(const union address *a)
{
	return a->any.sa_family == AF_INET ? sizeof(a->v4) : sizeof(a->v6);
}

/* Nothing is sent. A server may have an address of IPv6 and the network not. */
static bool way_to(const union address *a)
{
	int fd = socket(a->any.sa_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	bool way = fd >= 0 && !connect(fd, &a->any, length(a));

	if (fd >= 0)
		close(fd);
	return way;
}

static union address *more(struct found *f)
{
	return f->n < MOST ? &f->a[f->n++] : NULL;
}

/* ---- by the resolvers of the network ---- */

static const char *by_network(const char *name, struct found *f)
{
	const struct addrinfo hints = { .ai_family = AF_UNSPEC,
					.ai_socktype = SOCK_STREAM };
	struct addrinfo *found, *a;
	union address *to;
	int err = getaddrinfo(name, NULL, &hints, &found);

	if (err)
		return gai_strerror(err);
	for (a = found; a; a = a->ai_next)
		if (a->ai_addrlen <= sizeof(*to)) {
			to = more(f);
			if (to)
				memcpy(to, a->ai_addr, a->ai_addrlen);
		}
	freeaddrinfo(found);
	return NULL;
}

/* ---- by one that the user has named ---- */

#define ANSWER_MAX 4096
#define QUERY_MAX (HFIXEDSZ + MAXCDNAME + 1 + QFIXEDSZ)

struct query {
	int type;
	__u8 text[QUERY_MAX];
	int len;
	bool answered, cut;
	struct found found;
};

static long long now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_BOOTTIME, &t);
	return t.tv_sec * 1000ll + t.tv_nsec / 1000000;
}

static bool ready(int fd, short events, long long end)
{
	struct pollfd p = { .fd = fd, .events = events };
	long long left = end - now_ms();

	return left > 0 && poll(&p, 1, left) > 0;
}

static int connected(const union address *to, int type)
{
	int fd = socket(to->any.sa_family, type | SOCK_CLOEXEC | SOCK_NONBLOCK,
			0);

	if (fd >= 0 && connect(fd, &to->any, length(to)) &&
	    errno != EINPROGRESS) {
		close(fd);
		return -1;
	}
	return fd;
}

/* The addresses in an answer: of the name, or of the one that it is another
 * name for.
 */
static void take(struct query *q, const __u8 *m, int n)
{
	const __u8 *at = m + q->len, *end = m + n;
	const bool v4 = q->type == ns_t_a;
	int records = ntohs(((const HEADER *)m)->ancount), skipped;
	union address *to;
	char name[MAXDNAME];
	int type, len;

	for (; records; records--) {
		skipped = dn_expand(m, end, at, name, sizeof(name));
		if (skipped < 0 || end - at < skipped + RRFIXEDSZ)
			return;
		at += skipped + RRFIXEDSZ;
		type = at[-10] << 8 | at[-9];
		len = at[-2] << 8 | at[-1];
		if (end - at < len)
			return;
		to = type == q->type && len == (v4 ? 4 : 16) ? more(&q->found) :
							       NULL;
		if (to) {
			*to = (union address){};
			to->any.sa_family = v4 ? AF_INET : AF_INET6;
			memcpy(v4 ? (void *)&to->v4.sin_addr :
				    &to->v6.sin6_addr,
			       at, len);
		}
		at += len;
	}
}

/* Whether that is an answer to it. It has the question in it as it was asked.
 */
static bool answers(struct query *q, const __u8 *m, int n)
{
	const HEADER *h = (const void *)m;

	if (n < q->len || memcmp(m, q->text, 2) || !h->qr ||
	    ntohs(h->qdcount) != 1 ||
	    memcmp(m + HFIXEDSZ, q->text + HFIXEDSZ, q->len - HFIXEDSZ) ||
	    (h->rcode != ns_r_noerror && h->rcode != ns_r_nxdomain))
		return false;
	q->cut = h->tc;
	q->answered = !h->tc;
	if (q->answered)
		take(q, m, n);
	return true;
}

static void by_udp(const union address *to, struct query *q, int nq)
{
	int fd = connected(to, SOCK_DGRAM), i, k, n, left = nq;
	__u8 m[ANSWER_MAX];
	long long end;

	for (i = 0; fd >= 0 && left && i < TIMES; i++) {
		end = now_ms() + WITHIN;
		for (k = 0; k < nq; k++)
			if (!q[k].answered && !q[k].cut)
				send(fd, q[k].text, q[k].len, 0);
		while (left && ready(fd, POLLIN, end)) {
			n = recv(fd, m, sizeof(m), 0);
			if (n < 0) /* nobody is there */
				left = 0;
			for (k = 0; n >= 0 && k < nq; k++)
				left -= !q[k].answered && !q[k].cut &&
					answers(&q[k], m, n);
		}
	}
	if (fd >= 0)
		close(fd);
}

/* RFC 7766 8: the length stands before the message. */
static void by_tcp(const union address *to, struct query *q, long long end)
{
	int fd = connected(to, SOCK_STREAM), want = 2, n = 0, got;
	__u8 out[2 + QUERY_MAX], in[2 + ANSWER_MAX];

	if (fd < 0)
		return;
	out[0] = q->len >> 8;
	out[1] = q->len;
	memcpy(out + 2, q->text, q->len);
	if (ready(fd, POLLOUT, end))
		send(fd, out, 2 + q->len, MSG_NOSIGNAL);
	while (n < want && want <= (int)sizeof(in) && ready(fd, POLLIN, end)) {
		got = recv(fd, in + n, want - n, 0);
		if (got <= 0)
			break;
		n += got;
		if (n == 2)
			want += in[0] << 8 | in[1];
	}
	close(fd);
	if (n > 2 && n == want)
		answers(q, in + 2, n - 2);
}

static bool address(const char *text, const char *port, union address *a)
{
	*a = (union address){};
	if (inet_pton(AF_INET, text, &a->v4.sin_addr) == 1) {
		a->any.sa_family = AF_INET;
		a->v4.sin_port = htons(atoi(port));
	} else if (inet_pton(AF_INET6, text, &a->v6.sin6_addr) == 1) {
		a->any.sa_family = AF_INET6;
		a->v6.sin6_port = htons(atoi(port));
	}
	return a->any.sa_family;
}

/* The next one is asked only if the one before does not answer, and those of
 * the network never: it is these that the user trusts. resolvers: "ADDRESS PORT
 * ...".
 */
static const char *by_resolvers(const char *name, char *resolvers,
				struct found *f)
{
	struct query q[] = { { .type = ns_t_aaaa }, { .type = ns_t_a } };
	const int nq = ARRAY_SIZE(q);
	const char *at, *port;
	union address to;
	bool any = false;
	long long end;
	size_t i;
	int k;

	for (k = 0; k < nq; k++) {
		q[k].len = res_mkquery(ns_o_query, name, ns_c_in, q[k].type,
				       NULL, 0, NULL, q[k].text,
				       sizeof(q[k].text));
		if (q[k].len <= HFIXEDSZ)
			return "not a name";
		/* RFC 5452 9.2: a number that nobody can guess */
		arc4random_buf(q[k].text, 2);
	}
	while (!any && (at = strsep(&resolvers, " "))) {
		port = strsep(&resolvers, " ");
		if (!port || !address(at, port, &to))
			return "not the address of a resolver";
		by_udp(&to, q, nq);
		end = now_ms() + TCP_WITHIN;
		for (k = 0; k < nq; k++) {
			if (!q[k].answered)
				by_tcp(&to, &q[k], end);
			any |= q[k].answered;
		}
	}
	for (k = 0; k < nq; k++)
		for (i = 0; i < q[k].found.n && f->n < MOST; i++)
			f->a[f->n++] = q[k].found.a[i];
	return !any  ? "the resolver in the configuration does not answer" :
	       !f->n ? "the resolver in the configuration has no address" :
		       NULL;
}

static bool resolve_server(const char *name, const char *now, char *resolvers)
{
	struct found f = {};
	const union address *a, *first = NULL;
	const char *why = *resolvers ? by_resolvers(name, resolvers, &f) :
				       by_network(name, &f);

	if (why) {
		pr_warn("failed to resolve server %s: %s", name, why);
		return false;
	}
	for (a = f.a; a < f.a + f.n; a++)
		if (way_to(a) && (!first || !strcmp(text(a), now)))
			first = a;
	if (first)
		printf("%s %s\n", text(first), name);
	for (a = f.a; a < f.a + f.n; a++)
		if (a != first)
			printf("%s %s\n", text(a), name);
	return true;
}

int main(int argc, char **argv)
{
	bool ok = true;
	int i;

	log_init("bpfroute", false, LOG_INFO);
	for (i = 1; i + 2 < argc; i += 3)
		ok &= resolve_server(argv[i], argv[i + 1], argv[i + 2]);
	return !ok;
}
