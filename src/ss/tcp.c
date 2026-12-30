// SPDX-License-Identifier: GPL-2.0-or-later
/* TCP relay. Each connection has a Shadowsocks side and a plain side. Servers
 * accept the former and connect the latter, clients do the opposite. Once
 * established, both are handled in the same way: one flow decrypts chunks, the
 * other encrypts them.
 *
 * All connections share one receive buffer. A connection only allocates memory
 * for incomplete chunks and for data that could not be sent yet. In the latter
 * case, reading stops until it has been sent.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include "conf.h"
#include "dns.h"
#include "expect.h"
#include "history.h"
#include "lib/compiler.h"
#include "lib/container_of.h"
#include "lib/log.h"
#include "lib/loop.h"
#include "net.h"
#include "origin.h"
#include "proto.h"
#include "where.h"

#define SEGS 4
#define STRIDE (CHUNK_HEAD + CHUNK_MAX + TAG)
#define CAP (SEGS * STRIDE)
#define IOVS (2 * SEGS + 2)

#define STRANGERS_MAX 1024

/* A connection is closed if the server does not acknowledge data for this long.
 * This is the shortest time that RFC 9293 3.8.3 recommends. The default of the
 * kernel is about 15 minutes, see tcp_retries2 in ip-sysctl.rst.
 */
#define GONE_MS 100000

struct held {
	uint8_t *p;
	size_t at, n;
};

struct flow {
	struct aead aead;
	bool started; /* header has been processed */
	bool eof; /* end of stream received */
	bool over; /* and forwarded */
	bool known; /* length of the next chunk is known */
	size_t need;
	struct held in, out;
};

enum stage {
	FIRST, /* server: receiving the salt and fixed-length header */
	SECOND, /* server: receiving the variable-length header */
	RESOLVE,
	CONNECT,
	READY, /* client: connected before the connection has arrived */
	RELAY,
};

struct conn {
	struct watch ss, plain;
	struct flow open, seal;
	enum stage stage;
	struct timers *queue;
	struct timer timer;
	struct garbage garbage;
	const struct server *server; /* exactly one of these is set */
	const struct client *client;
	struct sockaddr_in6 peer;
	struct request request;
	struct target target;
	struct origin origin;
	struct lookup *lookup; /* used by servers */
	struct waiter waiter; /* used by clients */
	struct in6_addr addrs[DNS_ADDRS];
	int naddrs, tried;
	int err; /* error of the last attempt */
	bool expected; /* announced, has not arrived yet */
	struct conn *chain; /* next one in the list */
};

struct listener {
	struct watch w;
	struct timer timer;
	const struct server *server;
	const struct client *client;
};

static void conn_expired(struct timer *t);
static void conn_quiet(struct timer *t);
static void conn_unacked(struct timer *t);
static void accept_again(struct timer *t);

/* Announced connections by source port. Most ports have the same parity, see
 * __inet_hash_connect().
 */
static struct conn *expected[256];

/* until the client has authenticated */
static struct timers strangers = { .ms = 10000, .fire = conn_expired };
/* connection timeout per address, and for the last address */
static struct timers next_try = { .ms = 2000, .fire = conn_expired };
static struct timers last_try = { .ms = 30000, .fire = conn_expired };
/* until a request is sent without payload */
static struct timers silent = { .ms = 100, .fire = conn_quiet };
/* until an announced connection arrives after the reply */
static struct timers unclaimed = { .ms = 10000, .fire = conn_expired };
/* until it is checked whether the server has acknowledged all data */
static struct timers unacked = { .ms = GONE_MS, .fire = conn_unacked };
/* until accept() is retried after running out of descriptors */
static struct timers full = { .ms = 1000, .fire = accept_again };

static int nstrangers;
static uint8_t scratch[CAP];
static uint8_t head[REQUEST_MAX + REQUEST_PAYLOAD_MAX];

static void wait_for(struct conn *c, struct timers *q)
{
	if (c->queue)
		timer_stop(c->queue, &c->timer);
	if (c->queue == &strangers)
		nstrangers--;
	c->queue = q;
	if (q == &strangers)
		nstrangers++;
	if (q)
		timer_set(q, &c->timer);
}

static void flow_free(struct flow *f)
{
	aead_close(&f->aead);
	free(f->in.p);
	free(f->out.p);
}

static struct conn **expected_list(in_port_t port)
{
	return &expected[ntohs(port) / 2 % ARRAY_SIZE(expected)];
}

static void expected_add(struct conn *c)
{
	struct conn **list = expected_list(c->peer.sin6_port);

	c->expected = true;
	c->chain = *list;
	*list = c;
}

static void expected_del(struct conn *c)
{
	struct conn **at = expected_list(c->peer.sin6_port);

	while (*at != c)
		at = &(*at)->chain;
	*at = c->chain;
	c->expected = false;
}

static bool same_addr(const struct sockaddr_in6 *a,
		      const struct sockaddr_in6 *b)
{
	return a->sin6_port == b->sin6_port &&
	       IN6_ARE_ADDR_EQUAL(&a->sin6_addr, &b->sin6_addr);
}

static struct conn *expected_find(const struct client *client,
				  const struct sockaddr_in6 *peer,
				  const struct sockaddr_in6 *target)
{
	struct conn *c;

	for (c = *expected_list(peer->sin6_port); c; c = c->chain)
		if (c->client == client && same_addr(&c->peer, peer) &&
		    same_addr(&c->target.addr, target))
			return c;
	return NULL;
}

/* Report to the daemon whether the connection can be accepted. */
static void expected_reply(const struct conn *c, bool refused)
{
	const struct expected e = { .from = c->peer.sin6_addr,
				    .to = c->target.addr.sin6_addr,
				    .sport = c->peer.sin6_port,
				    .dport = c->target.addr.sin6_port,
				    .port = c->client->port,
				    .refused = refused };

	expect_reply(&e);
}

static void conn_free(struct conn *c)
{
	if (c->expected)
		expected_del(c);
	wait_for(c, NULL);
	if (c->lookup)
		dns_cancel(c->lookup);
	watch_close(&c->ss);
	watch_close(&c->plain);
	flow_free(&c->open);
	flow_free(&c->seal);
	aead_close(&c->request.aead);
	loop_free(&c->garbage, c);
}

/* Send an RST to both sides, regardless of how much has been read, to prevent
 * probing, SIP022 3.1.3.
 */
static void conn_reset(struct conn *c)
{
	struct linger l = { 1, 0 };

	if (c->ss.fd >= 0)
		setsockopt(c->ss.fd, SOL_SOCKET, SO_LINGER, &l, sizeof(l));
	if (c->plain.fd >= 0)
		setsockopt(c->plain.fd, SOL_SOCKET, SO_LINGER, &l, sizeof(l));
	conn_free(c);
}

/* more: additional information for the log, or empty */
static void refuse_with(struct conn *c, struct refusal why, const char *more)
{
	const struct server *s = c->server;
	char text[REFUSAL_TEXT];

	server_log_ratelimited(&s->limits->refused[why.reason],
			       refusal_level(why), s,
			       "refused connection from %s: %s%s",
			       net_addr_str(&c->peer), refusal_str(why, text),
			       more);
	conn_reset(c);
}

static void conn_refuse(struct conn *c, struct refusal why)
{
	refuse_with(c, why, "");
}

static void set_socket_options(int fd)
{
	net_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, 1);
	/* detect peers that disappeared without FIN or RST */
	net_setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, 1);
	net_setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, 600);
	net_setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, 30);
	net_setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, 4);
}

/* Set the events to wait for, based on the current state. */
static bool conn_wait(struct conn *c)
{
	uint32_t ss = 0, plain = 0;

	switch (c->stage) {
	case FIRST:
	case SECOND:
		ss = EPOLLIN;
		break;
	case RESOLVE:
	case READY:
		break;
	case CONNECT:
		if (c->server)
			plain = EPOLLOUT;
		else
			ss = EPOLLOUT;
		break;
	case RELAY:
		if (!c->open.eof && !c->open.out.n)
			ss |= EPOLLIN;
		if (!c->seal.eof && !c->seal.out.n)
			plain |= EPOLLIN;
		if (c->seal.out.n)
			ss |= EPOLLOUT;
		if (c->open.out.n)
			plain |= EPOLLOUT;
		break;
	default:
		break;
	}
	return watch_set(&c->ss, ss) && watch_set(&c->plain, plain);
}

static bool held_add(struct held *h, const struct iovec *v, int n)
{
	size_t len = 0;
	uint8_t *p;
	int i;

	for (i = 0; i < n; i++)
		len += v[i].iov_len;
	*h = (struct held){};
	if (!len)
		return true;
	p = malloc(len);
	if (!p)
		return false;
	h->p = p;
	h->n = len;
	for (i = 0; i < n; i++) {
		memcpy(p, v[i].iov_base, v[i].iov_len);
		p += v[i].iov_len;
	}
	return true;
}

/* Move the pending data to the start of the shared buffer. */
static void held_take(struct held *h)
{
	if (h->n)
		memcpy(scratch, h->p, h->n);
	free(h->p);
	*h = (struct held){};
}

/* Send as much as possible and store the rest. */
static bool flow_push(struct flow *f, int to, struct iovec *v, int n)
{
	struct msghdr m = { .msg_iov = v, .msg_iovlen = n };
	ssize_t r;

	while (m.msg_iovlen) {
		r = sendmsg(to, &m, MSG_NOSIGNAL);
		if (r < 0)
			return errno == EAGAIN &&
			       held_add(&f->out, m.msg_iov, m.msg_iovlen);
		while (m.msg_iovlen && (size_t)r >= m.msg_iov->iov_len) {
			r -= m.msg_iov->iov_len;
			m.msg_iov++;
			m.msg_iovlen--;
		}
		if (m.msg_iovlen) {
			m.msg_iov->iov_base =
				(uint8_t *)m.msg_iov->iov_base + r;
			m.msg_iov->iov_len -= r;
		}
	}
	return true;
}

static bool flow_flush(struct flow *f, int to)
{
	struct held *h = &f->out;
	ssize_t r;

	if (!h->n)
		return true;
	r = send(to, h->p + h->at, h->n, MSG_NOSIGNAL);
	if (r < 0)
		return errno == EAGAIN;
	h->at += r;
	h->n -= r;
	if (!h->n) {
		free(h->p);
		*h = (struct held){};
	}
	return true;
}

/* Encrypt a chunk in place, using the space before and after the payload. */
static struct iovec seal_chunk(struct flow *f, uint8_t *p, size_t n)
{
	uint8_t *q = p - CHUNK_HEAD;

	q[0] = n >> 8;
	q[1] = n;
	seal(&f->aead, q, 2);
	seal(&f->aead, p, n);
	return (struct iovec){ q, CHUNK_HEAD + n + TAG };
}

/* The timeout must not be set while the connection is idle, because it would also
 * apply to keepalive probes, and a single lost probe would close the connection,
 * see tcp_keepalive_timer().
 */
static void expect_acks(struct conn *c, bool yes)
{
	net_setsockopt(c->ss.fd, IPPROTO_TCP, TCP_USER_TIMEOUT,
		       yes ? GONE_MS : 0);
	wait_for(c, yes ? &unacked : NULL);
}

/* Encrypt a chunk, with the header if it is the first one. */
static int start_seal(struct conn *c, uint8_t *p, size_t n, struct iovec *v)
{
	struct flow *f = &c->seal;
	const struct client *cl = c->client;
	size_t len;

	f->started = true;
	if (cl) {
		expect_acks(c, true);
		len = request_make(&cl->key, &f->aead, &c->target,
				   (struct iovec){ p, n }, head);
		memcpy(c->request.salt, head, SALT);
		v[0] = (struct iovec){ head, len };
		return len ? 1 : -1;
	}
	if (!response_make(&c->server->key, c->request.salt, &f->aead, n, head))
		return -1;
	seal(&f->aead, p, n);
	v[0] = (struct iovec){ head, RESPONSE_FIRST };
	v[1] = (struct iovec){ p, n + TAG };
	return 2;
}

static void conn_unacked(struct timer *t)
{
	struct conn *c = container_of(t, struct conn, timer);
	struct tcp_info info = {};
	socklen_t len = sizeof(info);

	getsockopt(c->ss.fd, IPPROTO_TCP, TCP_INFO, &info, &len);
	if (info.tcpi_unacked || info.tcpi_notsent_bytes)
		wait_for(c, &unacked);
	else
		expect_acks(c, false);
}

static bool pump_seal(struct conn *c)
{
	struct flow *f = &c->seal;
	struct iovec in[SEGS], out[IOVS];
	uint8_t *p;
	size_t len;
	ssize_t r;
	int i, n = 0;

	for (i = 0; i < SEGS; i++)
		in[i] = (struct iovec){ scratch + i * STRIDE + CHUNK_HEAD,
					CHUNK_MAX };
	if (!f->started && c->client)
		in[0].iov_len = REQUEST_PAYLOAD_MAX;
	r = readv(c->plain.fd, in, SEGS);
	if (r < 0)
		return errno == EAGAIN;
	if (!r) {
		f->eof = true;
		if (!f->started && c->client) {
			/* the other direction may still be active */
			n = start_seal(c, NULL, 0, out);
			return n > 0 && flow_push(f, c->ss.fd, out, n);
		}
		return true;
	}
	if (c->client && !c->queue)
		expect_acks(c, true);
	for (i = 0; r; i++, r -= len) {
		p = in[i].iov_base;
		len = (size_t)r < in[i].iov_len ? (size_t)r : in[i].iov_len;
		if (f->started) {
			out[n++] = seal_chunk(f, p, len);
			continue;
		}
		n = start_seal(c, p, len, out);
		if (n < 0)
			return false;
	}
	return flow_push(f, c->ss.fd, out, n);
}

/* Decrypt all complete chunks at p and forward them. */
static bool open_chunks(struct conn *c, uint8_t *p, size_t have)
{
	struct flow *f = &c->open;
	/* empty chunks are not forwarded */
	static struct iovec v[256];
	struct iovec rest;
	size_t at = 0;
	int n = 0;

	for (;;) {
		if (!f->known) {
			if (have - at < CHUNK_HEAD)
				break;
			if (!unseal(&f->aead, p + at, 2))
				return false;
			f->need = p[at] << 8 | p[at + 1];
			f->known = true;
			at += CHUNK_HEAD;
		}
		if (have - at < f->need + TAG)
			break;
		if (!unseal(&f->aead, p + at, f->need))
			return false;
		f->known = false;
		if (f->need)
			v[n++] = (struct iovec){ p + at, f->need };
		at += f->need + TAG;
		if (n == 256) {
			/* too many small chunks for one call */
			if (f->out.n || !flow_push(f, c->plain.fd, v, n))
				return false;
			n = 0;
			if (f->out.n)
				break;
		}
	}
	rest = (struct iovec){ p + at, have - at };
	return held_add(&f->in, &rest, 1) && flow_push(f, c->plain.fd, v, n);
}

static bool pump_open(struct conn *c)
{
	struct flow *f = &c->open;
	const struct client *cl = c->client;
	size_t held = f->in.n, next = 0;
	char text[REFUSAL_TEXT];
	struct refusal why;
	ssize_t r;

	/* after the space for pending data */
	r = recv(c->ss.fd, scratch + held, CAP - held, 0);
	if (r < 0)
		return errno == EAGAIN;
	if (!r) {
		f->eof = true;
		/* false if the stream ended within a chunk */
		return !held && !f->known;
	}
	r += held;
	held_take(&f->in);
	if (f->started)
		return open_chunks(c, scratch, r);
	/* client: the header must arrive in a single read, SIP022 3.1.3 */
	if (r < RESPONSE_FIRST)
		why = REFUSED(TRUNCATED);
	else if (!c->seal.started)
		why = REFUSED(UNSOLICITED);
	else
		why = response_first(&cl->key, c->request.salt, &f->aead,
				     scratch, &next);
	if (why.reason) {
		/* the server cannot be used at all */
		client_log_ratelimited(&cl->limits->refused[why.reason],
				       LOG_WARNING, cl,
				       "rejected response from %s: %s",
				       net_addr_str(&cl->server),
				       refusal_str(why, text));
		return false;
	}
	f->started = true;
	f->known = true;
	f->need = next;
	return open_chunks(c, scratch + RESPONSE_FIRST, r - RESPONSE_FIRST);
}

/* Decrypt complete chunks in the pending data, as no further data may arrive.
 */
static bool open_held(struct conn *c)
{
	size_t held = c->open.in.n;

	if (!held || c->open.out.n || !c->open.started)
		return true;
	held_take(&c->open.in);
	return open_chunks(c, scratch, held);
}

static bool end_of(struct flow *f, int to)
{
	if (f->eof && !f->over && !f->out.n) {
		shutdown(to, SHUT_WR);
		f->over = true;
	}
	return f->over;
}

/* Called after each event. Closes the connection on error or completion. */
static void conn_settle(struct conn *c, bool ok)
{
	bool there, back;

	if (!ok) {
		conn_reset(c);
		return;
	}
	if (c->stage == RELAY) {
		there = end_of(&c->open, c->plain.fd);
		back = end_of(&c->seal, c->ss.fd);
		if (there && back) {
			conn_free(c);
			return;
		}
	}
	if (!conn_wait(c))
		conn_reset(c);
}

/* A client cannot connect to the server. Without a response from the server, an
 * announced connection is not refused: the app keeps trying, as with any host
 * that does not respond.
 */
static void no_server(struct conn *c, int err)
{
	client_log_ratelimited(&c->client->limits->connect, LOG_WARNING,
			       c->client, "failed to connect to %s: %s",
			       net_addr_str(&c->client->server), strerror(err));
	if (c->expected && err != ETIMEDOUT)
		expected_reply(c, true);
	conn_reset(c);
}

static void try_next(struct conn *c);

static void start_relay(struct conn *c)
{
	c->stage = RELAY;
	/* a client waits for data to send together with the header */
	wait_for(c, c->client ? &silent : NULL);
	conn_settle(c, flow_flush(&c->open, c->plain.fd) && open_held(c));
}

static void conn_connected(struct conn *c)
{
	struct watch *w = c->server ? &c->plain : &c->ss;
	socklen_t len = sizeof(int);
	int err = 0;

	getsockopt(w->fd, SOL_SOCKET, SO_ERROR, &err, &len);
	if (err && c->client) {
		no_server(c, err);
		return;
	}
	if (err) {
		c->err = err;
		watch_close(w);
		try_next(c);
		return;
	}
	if (!c->expected) {
		start_relay(c);
		return;
	}
	c->stage = READY;
	wait_for(c, &unclaimed);
	expected_reply(c, false);
	conn_settle(c, true);
}

static bool conn_connect(struct conn *c, const struct sockaddr_in6 *to)
{
	struct watch *w = c->server ? &c->plain : &c->ss;

	w->fd = net_socket(SOCK_STREAM);
	if (w->fd < 0) {
		pr_ratelimited(LOG_WARNING, "failed to create TCP socket: %s",
			       strerror(errno));
		return false;
	}
	set_socket_options(w->fd);
	if (c->client)
		return where_connect(c->client, w->fd, NULL);
	if (!origin_declare(w->fd, &c->origin))
		return false;
	return !connect(w->fd, (const void *)to, sizeof(*to)) ||
	       errno == EINPROGRESS;
}

static void try_next(struct conn *c)
{
	struct sockaddr_in6 to = { .sin6_family = AF_INET6,
				   .sin6_port = c->target.addr.sin6_port };

	c->stage = CONNECT;
	while (c->tried < c->naddrs) {
		to.sin6_addr = c->addrs[c->tried++];
		if (net_inside(&to.sin6_addr)) {
			conn_refuse(c, REFUSED(LOCAL_DESTINATION));
			return;
		}
		if (conn_connect(c, &to)) {
			wait_for(c,
				 c->tried < c->naddrs ? &next_try : &last_try);
			conn_settle(c, true);
			return;
		}
		c->err = errno;
		watch_close(&c->plain);
	}
	server_log(LOG_DEBUG, c->server, "failed to connect to %s: %s",
		   c->target.name[0] ? c->target.name :
				       net_addr_str(&c->target.addr),
		   strerror(c->err));
	conn_reset(c);
}

static void target_resolved(void *of, const struct found *found)
{
	struct conn *c = of;

	c->lookup = NULL;
	if (!found->n) {
		server_log(LOG_DEBUG, c->server, "failed to resolve %s: %s",
			   c->target.name, dns_error_str(found->why));
		conn_reset(c);
		return;
	}
	memcpy(c->addrs, found->addrs, sizeof(c->addrs));
	c->naddrs = found->n;
	try_next(c);
}

static void find_target(struct conn *c)
{
	c->origin = origin_of(&c->peer, c->server->name);
	if (!c->target.name[0]) {
		c->addrs[0] = c->target.addr.sin6_addr;
		c->naddrs = 1;
		try_next(c);
		return;
	}
	c->stage = RESOLVE;
	wait_for(c, NULL);
	c->lookup =
		dns_ask(c->target.name, &c->origin, NULL, target_resolved, c);
	conn_settle(c, c->lookup);
}

/* Read the variable-length header. Any data after it is stored. */
static void read_second(struct conn *c, uint8_t *p, size_t n)
{
	size_t whole = c->request.rest + TAG;
	struct iovec v = { p, n };
	uint8_t *payload;
	struct refusal why;
	size_t len;

	if (n < whole) {
		c->stage = SECOND;
		conn_settle(c, held_add(&c->open.in, &v, 1));
		return;
	}
	why = request_second(&c->request, p, &c->target, &payload, &len);
	if (why.reason) {
		conn_refuse(c, why);
		return;
	}
	c->open.aead = c->request.aead;
	c->request.aead.ctx = NULL;
	c->open.started = true;
	v = (struct iovec){ payload, len };
	if (!held_add(&c->open.out, &v, 1)) {
		conn_reset(c);
		return;
	}
	v = (struct iovec){ p + whole, n - whole };
	if (!held_add(&c->open.in, &v, 1)) {
		conn_reset(c);
		return;
	}
	find_target(c);
}

/* ---- salts of the last minute, SIP022 3.1.4 ---- */

struct salt {
	struct timer timer;
	struct salt *chain;
	uint8_t salt[SALT];
};

static void salt_expired(struct timer *t);
static struct timers salts = { .ms = REMEMBER_MS, .fire = salt_expired };
static struct salt *seen[4096];

/* Salts are random, so any part of them can be used as a hash. */
static struct salt **salt_slot(const uint8_t *salt)
{
	return &seen[(salt[0] << 8 | salt[1]) % 4096];
}

static void salt_expired(struct timer *t)
{
	struct salt *s = container_of(t, struct salt, timer), **at;

	for (at = salt_slot(s->salt); *at != s;)
		at = &(*at)->chain;
	*at = s->chain;
	free(s);
}

static struct refusal salt_add(const uint8_t salt[SALT])
{
	struct salt **slot = salt_slot(salt), *s;

	for (s = *slot; s; s = s->chain)
		if (!memcmp(s->salt, salt, SALT))
			return REFUSED(SALT_USED);
	s = calloc(1, sizeof(*s));
	if (!s)
		return REFUSED(NO_MEMORY);
	memcpy(s->salt, salt, SALT);
	s->chain = *slot;
	*slot = s;
	timer_set(&salts, &s->timer);
	return ACCEPTED;
}

/* Number of SYN-ACK retransmissions. These are the only ones possible before
 * the response to the request, see tcp_create_openreq_child() in
 * net/ipv4/tcp_minisocks.c.
 */
static unsigned int synack_retransmits(int fd)
{
	struct tcp_info info = {};
	socklen_t len = sizeof(info);

	getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len);
	return info.tcpi_total_retrans;
}

/* Reject a request with details for the log. Clients never reuse a salt, SIP022
 * 3.1.4, and TCP discards duplicate segments, so a known salt always indicates
 * a replay, regardless of the timestamp. If the salt is not known, the reason
 * for an invalid timestamp cannot be determined.
 */
static void refuse_request(struct conn *c, struct refusal why, struct past past)
{
	char more[96] = "";

	if (past.received) {
		why = REFUSED(SALT_USED);
		snprintf(more, sizeof(more), ", first received %u s ago",
			 past.age_s);
	} else if (why.by) {
		snprintf(
			more, sizeof(more),
			", salt not received in the last %u s, %u SYN-ACK retransmissions",
			past.age_s, synack_retransmits(c->ss.fd));
	}
	refuse_with(c, why, more);
}

static void read_first(struct conn *c)
{
	struct past past = {};
	struct refusal why = REFUSED(TRUNCATED);
	ssize_t n;

	/* the request must arrive in a single read, SIP022 3.1.3 */
	n = recv(c->ss.fd, scratch, CHUNK_MAX, 0);
	if (n < 0 && errno == EAGAIN)
		return;
	if (n <= 0) {
		conn_reset(c);
		return;
	}
	if (n >= REQUEST_FIRST)
		why = request_first(&c->server->key, scratch, &c->request);
	/* accepted, or rejected only because of the timestamp: the tag was
	 * valid
	 */
	if (!why.reason || why.by)
		past = history_add(c->request.salt);
	if (!why.reason)
		why = salt_add(c->request.salt);
	if (why.by || why.reason == REFUSAL_SALT_USED) {
		refuse_request(c, why, past);
	} else if (why.reason) {
		conn_refuse(c, why);
	} else {
		net_authenticated(c->server, &c->peer, "connection");
		read_second(c, scratch + REQUEST_FIRST, n - REQUEST_FIRST);
	}
}

static void read_rest(struct conn *c)
{
	size_t held = c->open.in.n;
	ssize_t n;

	n = recv(c->ss.fd, scratch + held, CAP - held, 0);
	if (n < 0 && errno == EAGAIN)
		return;
	if (n <= 0) {
		conn_reset(c);
		return;
	}
	held_take(&c->open.in);
	read_second(c, scratch, held + n);
}

static void ss_ready(struct watch *w, uint32_t events)
{
	struct conn *c = container_of(w, struct conn, ss);
	bool ok = true;

	switch (c->stage) {
	case FIRST:
		read_first(c);
		return;
	case SECOND:
		read_rest(c);
		return;
	case CONNECT:
		conn_connected(c);
		return;
	case RESOLVE:
	case READY:
	case RELAY:
	default:
		break;
	}
	if (c->seal.out.n && events & ~EPOLLIN)
		ok = flow_flush(&c->seal, w->fd);
	if (ok && w->events & EPOLLIN && events & ~EPOLLOUT)
		ok = pump_open(c);
	conn_settle(c, ok);
}

static void plain_ready(struct watch *w, uint32_t events)
{
	struct conn *c = container_of(w, struct conn, plain);
	bool ok = true;

	if (c->stage == CONNECT) {
		conn_connected(c);
		return;
	}
	if (c->open.out.n && events & ~EPOLLIN)
		ok = flow_flush(&c->open, w->fd) && open_held(c);
	if (ok && w->events & EPOLLIN && events & ~EPOLLOUT)
		ok = pump_seal(c);
	conn_settle(c, ok);
}

static void conn_expired(struct timer *t)
{
	struct conn *c = container_of(t, struct conn, timer);

	if (c->stage != CONNECT) {
		conn_reset(c);
		return;
	}
	if (c->client) {
		no_server(c, ETIMEDOUT);
		return;
	}
	c->err = ETIMEDOUT;
	watch_close(&c->plain);
	try_next(c);
}

static void conn_quiet(struct timer *t)
{
	struct conn *c = container_of(t, struct conn, timer);
	struct iovec v[2];
	int n = start_seal(c, NULL, 0, v);

	conn_settle(c, n > 0 && flow_push(&c->seal, c->ss.fd, v, n));
}

static void accept_again(struct timer *t)
{
	struct listener *l = container_of(t, struct listener, timer);

	if (!watch_set(&l->w, EPOLLIN))
		timer_set(&full, t);
}

static void to_server(struct conn *c)
{
	if (!conn_connect(c, NULL)) {
		no_server(c, errno);
		return;
	}
	c->stage = CONNECT;
	wait_for(c, &last_try);
	conn_settle(c, true);
}

static void server_found(struct waiter *w)
{
	struct conn *c = container_of(w, struct conn, waiter);

	if (where_known(c->client))
		to_server(c);
	else
		no_server(c, EDESTADDRREQ);
}

/* target has been set */
static void start_client(struct conn *c)
{
	if (where_known(c->client)) {
		to_server(c);
		return;
	}
	/* no data is read and no timeout is set until the name is resolved */
	c->stage = RESOLVE;
	c->waiter.ready = server_found;
	where_ask(c->client, &c->waiter);
	conn_settle(c, true);
}

static struct conn *conn_new(const struct server *server,
			     const struct client *client,
			     const struct sockaddr_in6 *peer)
{
	struct conn *c = calloc(1, sizeof(*c));

	if (!c)
		return NULL;
	c->ss = (struct watch){ .fd = -1, .ready = ss_ready };
	c->plain = (struct watch){ .fd = -1, .ready = plain_ready };
	c->server = server;
	c->client = client;
	c->peer = *peer;
	return c;
}

void tcp_expect(const struct client *client, const struct expected *e)
{
	const struct sockaddr_in6 peer = { .sin6_family = AF_INET6,
					   .sin6_port = e->sport,
					   .sin6_addr = e->from };
	const struct sockaddr_in6 target = { .sin6_family = AF_INET6,
					     .sin6_port = e->dport,
					     .sin6_addr = e->to };
	struct conn *c = expected_find(client, &peer, &target);

	if (c) {
		/* the SYN was retransmitted */
		if (c->stage == READY)
			expected_reply(c, false);
		return;
	}
	c = conn_new(NULL, client, &peer);
	if (!c)
		return;
	c->target.addr = target;
	expected_add(c);
	if (!net_itself(client, &target)) {
		start_client(c);
		return;
	}
	expected_reply(c, true);
	conn_reset(c);
}

static void client_accept(const struct client *client, int fd,
			  const struct sockaddr_in6 *peer)
{
	struct sockaddr_in6 target = {};
	socklen_t len = sizeof(target);
	struct conn *c;

	/* original destination before the redirection */
	if (getsockname(fd, (void *)&target, &len)) {
		close(fd);
		return;
	}
	c = expected_find(client, peer, &target);
	if (c) {
		expected_del(c);
		c->plain.fd = fd;
		if (c->stage == READY)
			start_relay(c);
		return;
	}
	c = conn_new(NULL, client, peer);
	if (!c) {
		close(fd);
		return;
	}
	c->plain.fd = fd;
	c->target.addr = target;
	if (net_itself(client, &target))
		conn_reset(c);
	else
		start_client(c);
}

static void server_accept(const struct server *server, int fd,
			  const struct sockaddr_in6 *peer)
{
	struct conn *c = conn_new(server, NULL, peer);

	if (!c) {
		close(fd);
		return;
	}
	c->ss.fd = fd;
	/* close the oldest unauthenticated connection */
	if (nstrangers >= STRANGERS_MAX)
		conn_reset(container_of(strangers.first, struct conn, timer));
	wait_for(c, &strangers);
	conn_settle(c, true);
}

static void accept_ready(struct watch *w, uint32_t events)
{
	struct listener *l = container_of(w, struct listener, w);
	struct sockaddr_in6 peer = {};
	socklen_t len;
	int fd, i;

	(void)events;
	for (i = 0; i < 64; i++) {
		len = sizeof(peer);
		fd = accept4(w->fd, (void *)&peer, &len,
			     SOCK_NONBLOCK | SOCK_CLOEXEC);
		if (fd >= 0) {
			set_socket_options(fd);
			if (l->server)
				server_accept(l->server, fd, &peer);
			else
				client_accept(l->client, fd, &peer);
			continue;
		}
		if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS ||
		    errno == ENOMEM) {
			pr_ratelimited(
				LOG_WARNING,
				"failed to accept connection: %s, retrying in 1 s",
				strerror(errno));
			watch_set(w, 0);
			timer_set(&full, &l->timer);
		} else if (errno == EINVAL) {
			/* closed by SOCK_DESTROY, no longer listening */
			watch_set(w, 0);
		}
		return;
	}
}

static void listen_to(struct listener *l, const struct server *s,
		      const struct client *c, const struct listening *at)
{
	l->server = s;
	l->client = c;
	l->w.ready = accept_ready;
	l->w.fd = net_listen(at, SOCK_STREAM, c, s ? "server" : "client",
			     s ? s->name : c->name);
	if (!watch_set(&l->w, EPOLLIN))
		die("out of memory");
}

void tcp_init(void)
{
	int i, j, n = conf.nclients;
	/* Listeners are never freed and only referenced by epoll. This pointer
	 * is for LeakSanitizer; the compiler considers it unused.
	 */
	static struct listener *all __used;
	struct listener *l;

	timers_add(&strangers);
	timers_add(&next_try);
	timers_add(&last_try);
	timers_add(&silent);
	timers_add(&unclaimed);
	timers_add(&unacked);
	timers_add(&full);
	timers_add(&salts);
	history_init();
	for (i = 0; i < conf.nservers; i++)
		n += conf.servers[i].nlisten;
	all = calloc(n, sizeof(*l));
	l = all;
	if (!l)
		die("out of memory");
	for (i = 0; i < conf.nservers; i++)
		for (j = 0; j < conf.servers[i].nlisten; j++)
			listen_to(l++, &conf.servers[i], NULL,
				  &conf.servers[i].listen[j]);
	for (i = 0; i < conf.nclients; i++)
		listen_to(l++, NULL, &conf.clients[i],
			  &(struct listening){
				  .at = { .sin6_family = AF_INET6,
					  .sin6_port =
						  htons(conf.clients[i].port) },
				  .both = true });
}
