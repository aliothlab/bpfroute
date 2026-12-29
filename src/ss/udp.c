// SPDX-License-Identifier: GPL-2.0-or-later
/* UDP relay. A server uses one socket for each client session. A client uses
 * one socket to the server for each socket of a program, which can send to any
 * destination and receive from any address.
 */
#define _GNU_SOURCE
#include <endian.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include "conf.h"
#include "dns.h"
#include "lib/compiler.h"
#include "lib/container_of.h"
#include "lib/log.h"
#include "lib/loop.h"
#include "lib/strscpy.h"
#include "net.h"
#include "origin.h"
#include "proto.h"
#include "where.h"

/* SIP022 requires 60 seconds, RFC 4787 REQ-5 requires 120 */
#define IDLE_MS 120000
#define SESSIONS_MAX 16384
#define NAMES_MAX 16
#define QUEUE_MAX 8
#define SPOOFS_MAX 4096
#define SLOTS 1024

#define BATCH 32
#define PAYLOAD_MAX 65535
#define ROOM (PACKET_HEAD_MAX + PAYLOAD_MAX + TAG)

struct listener {
	struct watch w;
	const struct server *server;
	const struct client *client;
};

/* A name used by a session, and the packets waiting for its address. */
struct name {
	struct name *next;
	struct session *session;
	struct lookup *lookup;
	bool known;
	char name[NAME_MAX_LEN + 1];
	struct in6_addr addr;
	int n;
	struct {
		uint8_t *p;
		size_t len;
		in_port_t port;
	} queue[QUEUE_MAX];
};

/* State of the remote sender. A restarted server uses a new session ID. */
struct sender {
	uint64_t id;
	struct aead aead;
	struct window window;
	int64_t seen;
};

struct session {
	struct watch w; /* server: to the destinations, client: to the server */
	struct timer timer;
	struct garbage garbage;
	struct session *chain;
	const struct listener *from;
	struct sockaddr_in6 peer; /* the client or the program */
	struct in6_pktinfo here; /* server: local address used by the client */
	struct in6_addr server; /* client: current address of the server */
	uint64_t id, sent; /* session ID and packet ID of this side */
	struct aead aead;
	struct sender in[2]; /* current and previous; servers only use one */
	struct origin origin;
	struct name *names;
};

/* Socket for sending responses to a program from a remote address. */
struct spoof {
	struct timer timer;
	struct spoof *chain;
	struct sockaddr_in6 at;
	int fd;
};

static void idle(struct timer *t);
static void spoof_idle(struct timer *t);
static struct timers sessions = { .ms = IDLE_MS, .fire = idle };
static struct timers spoofs = { .ms = IDLE_MS, .fire = spoof_idle };
static struct session *slots[SLOTS];
static struct spoof *spoof_slots[SLOTS];
static int nsessions, nspoofs;

static uint8_t in[BATCH][ROOM];

/* Buffer for control messages. */
union control {
	/* dual-stack sockets may receive both types */
	char buf[CMSG_SPACE(sizeof(struct sockaddr_in6)) +
		 CMSG_SPACE(sizeof(struct sockaddr_in))];
	char info[CMSG_SPACE(sizeof(struct in6_pktinfo))];
} __aligned(alignof(struct cmsghdr));

/* ---- sending: consecutive packets for the same socket are batched ---- */

static struct {
	struct mmsghdr m[BATCH];
	struct iovec v[BATCH];
	struct sockaddr_in6 to[BATCH];
	union control control[BATCH];
	int fd, n;
	struct session *to_server; /* set if a client is sending to its server */
} out;

static bool reconnect(struct session *s);

/* Whether the network has changed, so that the local address or the address of
 * the server can no longer be used.
 */
static bool stranded(int err)
{
	return err == ENETUNREACH || err == EHOSTUNREACH || err == EINVAL ||
	       err == EADDRNOTAVAIL || err == EDESTADDRREQ;
}

static void out_flush(void)
{
	bool tried = !out.to_server;
	int at = 0, r;

	while (at < out.n) {
		r = sendmmsg(out.fd, out.m + at, out.n - at, MSG_DONTWAIT);
		if (r < 0 && !tried && stranded(errno)) {
			tried = true;
			if (reconnect(out.to_server))
				continue;
		}
		/* packets that cannot be sent are dropped */
		at += r > 0 ? r : 1;
	}
	out.n = 0;
	out.to_server = NULL;
}

/* Queue a packet. to is NULL if the socket is connected. here is NULL if the
 * kernel should choose the source address. p must remain valid until
 * out_flush().
 */
static void out_add(int fd, const struct sockaddr_in6 *to,
		    const struct in6_pktinfo *here, uint8_t *p, size_t n)
{
	struct cmsghdr *c;
	int i;

	if (out.n == BATCH || (out.n && out.fd != fd))
		out_flush();
	i = out.n++;
	out.fd = fd;
	out.v[i] = (struct iovec){ p, n };
	out.m[i].msg_hdr =
		(struct msghdr){ .msg_iov = &out.v[i], .msg_iovlen = 1 };
	if (to) {
		out.to[i] = *to;
		out.m[i].msg_hdr.msg_name = &out.to[i];
		out.m[i].msg_hdr.msg_namelen = sizeof(*to);
	}
	if (here) {
		out.m[i].msg_hdr.msg_control = out.control[i].info;
		out.m[i].msg_hdr.msg_controllen = sizeof(out.control[i].info);
		c = CMSG_FIRSTHDR(&out.m[i].msg_hdr);
		c->cmsg_level = IPPROTO_IPV6;
		c->cmsg_type = IPV6_PKTINFO;
		c->cmsg_len = CMSG_LEN(sizeof(*here));
		memcpy(CMSG_DATA(c), here, sizeof(*here));
	}
}

/* ---- receiving, with space for a header before each packet ---- */

static struct {
	struct mmsghdr m[BATCH];
	struct iovec v[BATCH];
	struct sockaddr_in6 from[BATCH];
	union control control[BATCH];
} got;

static int receive(int fd, bool control)
{
	int i;

	for (i = 0; i < BATCH; i++) {
		got.v[i] =
			(struct iovec){ in[i] + PACKET_HEAD_MAX, PAYLOAD_MAX };
		got.m[i].msg_hdr = (struct msghdr){
			.msg_name = &got.from[i],
			.msg_namelen = sizeof(got.from[i]),
			.msg_iov = &got.v[i],
			.msg_iovlen = 1,
			.msg_control = control ? &got.control[i] : NULL,
			.msg_controllen = control ? sizeof(got.control[i]) : 0,
		};
	}
	return recvmmsg(fd, got.m, BATCH, MSG_DONTWAIT, NULL);
}

/* Original destination of a packet, as an IPv6 address. */
static bool sent_to(struct msghdr *m, struct sockaddr_in6 *to)
{
	struct sockaddr_in v4;
	struct cmsghdr *c;

	for (c = CMSG_FIRSTHDR(m); c; c = CMSG_NXTHDR(m, c)) {
		if (c->cmsg_level == IPPROTO_IPV6 &&
		    c->cmsg_type == IPV6_ORIGDSTADDR) {
			memcpy(to, CMSG_DATA(c), sizeof(*to));
			return true;
		}
		if (c->cmsg_level == IPPROTO_IP &&
		    c->cmsg_type == IP_ORIGDSTADDR) {
			memcpy(&v4, CMSG_DATA(c), sizeof(v4));
			*to = (struct sockaddr_in6){ .sin6_family = AF_INET6,
						     .sin6_port = v4.sin_port };
			to->sin6_addr.s6_addr[10] = 0xff;
			to->sin6_addr.s6_addr[11] = 0xff;
			memcpy(to->sin6_addr.s6_addr + 12, &v4.sin_addr, 4);
			return true;
		}
	}
	return false;
}

/* Local address that a packet was sent to. Responses must come from it, because
 * clients may ignore others. The interface is only set for link-local
 * addresses.
 */
static bool came_to(struct msghdr *m, struct in6_pktinfo *here)
{
	struct cmsghdr *c;

	for (c = CMSG_FIRSTHDR(m); c; c = CMSG_NXTHDR(m, c)) {
		if (c->cmsg_level != IPPROTO_IPV6 ||
		    c->cmsg_type != IPV6_PKTINFO)
			continue;
		memcpy(here, CMSG_DATA(c), sizeof(*here));
		if (!IN6_IS_ADDR_LINKLOCAL(&here->ipi6_addr))
			here->ipi6_ifindex = 0;
		return true;
	}
	return false;
}

/* ---- sessions ---- */

static void names_free(struct session *s);

static uint64_t random64(void)
{
	uint64_t v;

	random_bytes(&v, sizeof(v));
	return v;
}

static unsigned int addr_hash(const struct sockaddr_in6 *a)
{
	uint64_t v[2];

	memcpy(v, &a->sin6_addr, sizeof(v));
	return (v[0] ^ v[1] ^ ntohs(a->sin6_port)) * 0x9e3779b97f4a7c15ull >>
	       32;
}

/* Servers look up sessions by session ID, clients by the address of the
 * program.
 */
static struct session **slot_by_id(uint64_t id)
{
	return &slots[id % SLOTS];
}

static struct session **slot_by_addr(const struct sockaddr_in6 *peer)
{
	return &slots[addr_hash(peer) % SLOTS];
}

static bool same_addr(const struct sockaddr_in6 *a,
		      const struct sockaddr_in6 *b)
{
	return a->sin6_port == b->sin6_port &&
	       IN6_ARE_ADDR_EQUAL(&a->sin6_addr, &b->sin6_addr);
}

static struct session *session_new(const struct listener *from,
				   const struct key *key, struct session **at,
				   void (*ready)(struct watch *, uint32_t))
{
	struct session *s;
	uint8_t salt[8];

	if (nsessions == SESSIONS_MAX) {
		pr_ratelimited(LOG_WARNING,
			       "more than %d UDP sessions, refusing new ones",
			       SESSIONS_MAX);
		return NULL;
	}
	s = calloc(1, sizeof(*s));
	if (!s)
		return NULL;
	s->from = from;
	s->id = random64();
	/* the salt is the session ID in network byte order */
	memcpy(salt, &(uint64_t){ htobe64(s->id) }, sizeof(salt));
	s->w = (struct watch){ .fd = net_socket(SOCK_DGRAM), .ready = ready };
	if (s->w.fd < 0 ||
	    !aead_open(&s->aead, key, salt, sizeof(salt), true)) {
		pr_ratelimited(LOG_WARNING, "failed to create UDP session: %s",
			       strerror(errno));
		watch_close(&s->w);
		free(s);
		return NULL;
	}
	s->chain = *at;
	*at = s;
	nsessions++;
	timer_set(&sessions, &s->timer);
	return s;
}

static void session_free(struct session *s)
{
	struct session **at;

	/* queued packets may still use this socket */
	out_flush();
	at = s->from->server ? slot_by_id(s->in[0].id) : slot_by_addr(&s->peer);
	while (*at != s)
		at = &(*at)->chain;
	*at = s->chain;
	nsessions--;
	timer_stop(&sessions, &s->timer);
	watch_close(&s->w);
	names_free(s);
	aead_close(&s->aead);
	aead_close(&s->in[0].aead);
	aead_close(&s->in[1].aead);
	loop_free(&s->garbage, s);
}

static void idle(struct timer *t)
{
	session_free(container_of(t, struct session, timer));
}

/* ---- server ---- */

static void to_world(struct session *s, const struct in6_addr *addr,
		     in_port_t port, uint8_t *p, size_t n)
{
	struct sockaddr_in6 to = { .sin6_family = AF_INET6,
				   .sin6_port = port,
				   .sin6_addr = *addr };

	if (!net_inside(addr))
		out_add(s->w.fd, &to, NULL, p, n);
}

static void name_free(struct name *n)
{
	if (n->lookup)
		dns_cancel(n->lookup);
	while (n->n)
		free(n->queue[--n->n].p);
	free(n);
}

static void names_free(struct session *s)
{
	struct name *n;

	while ((n = s->names)) {
		s->names = n->next;
		name_free(n);
	}
}

static void name_known(void *of, const struct found *found)
{
	struct name *n = of;
	int i;

	n->lookup = NULL;
	if (found->n) {
		n->addr = found->addrs[0];
		n->known = true;
	}
	for (i = 0; i < n->n; i++) {
		if (found->n)
			to_world(n->session, &n->addr, n->queue[i].port,
				 n->queue[i].p, n->queue[i].len);
	}
	out_flush();
	while (n->n)
		free(n->queue[--n->n].p);
}

static struct name *name_get(struct session *s, const char *name)
{
	struct name **at, *n;
	int count = 0;

	for (at = &s->names; (n = *at); at = &n->next) {
		if (!strcmp(n->name, name))
			break;
		if (++count == NAMES_MAX) {
			/* least recently used */
			*at = NULL;
			name_free(n);
			n = NULL;
			break;
		}
	}
	if (n) {
		*at = n->next;
	} else {
		n = calloc(1, sizeof(*n));
		if (!n)
			return NULL;
		n->session = s;
		strscpy(n->name, name, sizeof(n->name));
	}
	n->next = s->names;
	s->names = n;
	return n;
}

static void to_name(struct session *s, const struct packet *k)
{
	struct name *n = name_get(s, k->target.name);
	uint8_t *p;

	if (!n)
		return;
	if (n->known) {
		to_world(s, &n->addr, k->target.addr.sin6_port, k->payload,
			 k->len);
		return;
	}
	if (n->n < QUEUE_MAX) {
		p = malloc(k->len ? k->len : 1);
		if (!p)
			return;
		memcpy(p, k->payload, k->len);
		n->queue[n->n].p = p;
		n->queue[n->n].len = k->len;
		n->queue[n->n++].port = k->target.addr.sin6_port;
	}
	if (!n->lookup)
		n->lookup = dns_ask(n->name, &s->origin, NULL, name_known, n);
}

static void from_world(struct watch *w, uint32_t events)
{
	struct session *s = container_of(w, struct session, w);
	const struct listener *l = s->from;
	struct packet k = { .session = s->id, .client = s->in[0].id };
	struct iovec v;
	int i, n;

	(void)events;
	n = receive(w->fd, false);
	for (i = 0; i < n; i++) {
		k.id = s->sent++;
		k.target.addr = got.from[i];
		k.payload = in[i] + PACKET_HEAD_MAX;
		k.len = got.m[i].msg_len;
		v = packet_make(&l->server->key, &s->aead, true, &k);
		out_add(l->w.fd, &s->peer, &s->here, v.iov_base, v.iov_len);
	}
	out_flush();
	if (n > 0)
		timer_set(&sessions, &s->timer);
}

static struct session *session_find(const struct listener *l,
				    const struct packet *k, struct session **at)
{
	struct session *s;

	for (s = *at; s; s = s->chain)
		if (s->from->server == l->server && s->in[0].id == k->session)
			return s;
	return NULL;
}

/* Create a session for an authenticated client. */
static struct session *session_begin(struct listener *l, const struct packet *k,
				     struct aead *opens,
				     const struct sockaddr_in6 *peer)
{
	const struct server *sv = l->server;
	struct session *s =
		session_new(l, &sv->key, slot_by_id(k->session), from_world);

	if (!s) {
		aead_close(opens);
		return NULL;
	}
	s->in[0].id = k->session;
	s->in[0].aead = *opens;
	s->peer = *peer;
	s->origin = origin_of(peer, sv->name);
	if (!origin_declare(s->w.fd, &s->origin) ||
	    !watch_set(&s->w, EPOLLIN)) {
		session_free(s);
		return NULL;
	}
	return s;
}

static struct refusal server_take(struct listener *l, uint8_t *p, size_t n,
				  const struct sockaddr_in6 *peer,
				  const struct in6_pktinfo *here)
{
	const struct server *sv = l->server;
	struct aead fresh = {};
	struct refusal why;
	struct session *s;
	struct packet k;

	why = packet_head(&sv->key, p, n, &k);
	if (why.reason)
		return why;
	s = session_find(l, &k, slot_by_id(k.session));
	if (s && !window_fits(&s->in[0].window, k.id))
		return REFUSED(PACKET_ID);
	if (!s && !aead_open(&fresh, &sv->key, k.head, 8, false))
		return REFUSED(NO_MEMORY);
	why = packet_body(s ? &s->in[0].aead : &fresh, false, p, n, &k);
	if (why.reason) {
		aead_close(&fresh);
		return why;
	}
	net_authenticated(sv, peer, "packet");
	if (!s) {
		s = session_begin(l, &k, &fresh, peer);
		if (!s)
			return ACCEPTED;
	}
	window_add(&s->in[0].window, k.id);
	if (!IN6_ARE_ADDR_EQUAL(&s->peer.sin6_addr, &peer->sin6_addr)) {
		/* the address of the client has changed */
		s->origin = origin_of(peer, sv->name);
		if (!origin_declare(s->w.fd, &s->origin)) {
			session_free(s);
			return ACCEPTED;
		}
	}
	/* the client may have used another local address with a different
	 * socket
	 */
	s->from = l;
	s->peer = *peer;
	s->here = *here;
	timer_set(&sessions, &s->timer);
	if (k.target.name[0])
		to_name(s, &k);
	else
		to_world(s, &k.target.addr.sin6_addr, k.target.addr.sin6_port,
			 k.payload, k.len);
	return ACCEPTED;
}

static void server_ready(struct watch *w, uint32_t events)
{
	struct listener *l = container_of(w, struct listener, w);
	struct in6_pktinfo here;
	char text[REFUSAL_TEXT];
	struct refusal why;
	int i, n;

	(void)events;
	n = receive(w->fd, true);
	for (i = 0; i < n; i++) {
		if (!came_to(&got.m[i].msg_hdr, &here))
			continue;
		why = server_take(l, in[i] + PACKET_HEAD_MAX, got.m[i].msg_len,
				  &got.from[i], &here);
		if (why.reason)
			server_log_ratelimited(
				&l->server->limits->refused[why.reason],
				refusal_level(why), l->server,
				"dropped packet from %s: %s",
				net_addr_str(&got.from[i]),
				refusal_str(why, text));
	}
	out_flush();
}

/* ---- client ---- */

static struct spoof **spoof_slot(const struct sockaddr_in6 *at)
{
	return &spoof_slots[addr_hash(at) % SLOTS];
}

static void spoof_idle(struct timer *t)
{
	struct spoof *s = container_of(t, struct spoof, timer), **at;

	out_flush();
	for (at = spoof_slot(&s->at); *at != s;)
		at = &(*at)->chain;
	*at = s->chain;
	timer_stop(&spoofs, &s->timer);
	close(s->fd);
	free(s);
	nspoofs--;
}

/* Never read from: bpfroute delivers packets for this address to the listener.
 */
static int spoof_get(const struct client *c, const struct sockaddr_in6 *from)
{
	struct spoof **slot = spoof_slot(from), *s;

	for (s = *slot; s; s = s->chain) {
		if (same_addr(&s->at, from)) {
			timer_set(&spoofs, &s->timer);
			return s->fd;
		}
	}
	if (nspoofs == SPOOFS_MAX)
		spoof_idle(spoofs.first);
	s = calloc(1, sizeof(*s));
	if (!s)
		return -1;
	s->at = *from;
	s->at.sin6_scope_id = 0;
	s->fd = helper_socket(&s->at);
	if (s->fd < 0) {
		client_log_ratelimited(&c->limits->spoof, LOG_WARNING, c,
				       "failed to bind source address %s: %s",
				       net_addr_str(from), strerror(errno));
		free(s);
		return -1;
	}
	s->chain = *slot;
	*slot = s;
	nspoofs++;
	timer_set(&spoofs, &s->timer);
	return s->fd;
}

/* Decrypt a response from the current or the previous server session. A
 * restarted server uses a new session ID, SIP022 3.2.4.
 */
static struct refusal answer_open(struct session *s, uint8_t *p, size_t n,
				  struct packet *k)
{
	const struct key *key = &s->from->client->key;
	struct sender *server = NULL, new = {};
	struct refusal why;
	int i;

	why = packet_head(key, p, n, k);
	if (why.reason)
		return why;
	for (i = 0; i < 2; i++)
		if (s->in[i].aead.ctx && s->in[i].id == k->session)
			server = &s->in[i];
	if (server && !window_fits(&server->window, k->id))
		return REFUSED(PACKET_ID);
	if (!server && s->in[1].aead.ctx &&
	    loop_now() - s->in[1].seen < 2 * TS_MAX * 1000)
		return REFUSED(SERVER_SESSIONS);
	if (!server && !aead_open(&new.aead, key, k->head, 8, false))
		return REFUSED(NO_MEMORY);
	why = packet_body(server ? &server->aead : &new.aead, true, p, n, k);
	if (!why.reason && k->client != s->id)
		why = REFUSED(OTHER_SESSION);
	if (!why.reason && k->target.name[0])
		why = REFUSED(ADDRESS);
	if (why.reason) {
		aead_close(&new.aead);
		return why;
	}
	if (!server) {
		aead_close(&s->in[1].aead);
		s->in[1] = s->in[0];
		server = &s->in[0];
		*server = new;
		server->id = k->session;
	}
	window_add(&server->window, k->id);
	server->seen = loop_now();
	return ACCEPTED;
}

static void from_server(struct watch *w, uint32_t events)
{
	struct session *s = container_of(w, struct session, w);
	const struct client *c = s->from->client;
	char text[REFUSAL_TEXT];
	struct refusal why;
	struct packet k;
	int fd, i, n;

	(void)events;
	n = receive(w->fd, false);
	for (i = 0; i < n; i++) {
		why = answer_open(s, in[i] + PACKET_HEAD_MAX, got.m[i].msg_len,
				  &k);
		if (why.reason) {
			/* may be sent by anyone using the address of the server
			 */
			client_log_ratelimited(&c->limits->refused[why.reason],
					       LOG_INFO, c,
					       "dropped response from %s: %s",
					       net_addr_str(&got.from[i]),
					       refusal_str(why, text));
			continue;
		}
		timer_set(&sessions, &s->timer);
		fd = spoof_get(c, &k.target.addr);
		if (fd >= 0)
			out_add(fd, &s->peer, NULL, k.payload, k.len);
	}
	out_flush();
}

/* Connect to the current address of the server. */
static bool to_server(struct session *s)
{
	const struct client *c = s->from->client;

	if (where_connect(c, s->w.fd, &s->server))
		return true;
	client_log_ratelimited(&c->limits->connect, LOG_WARNING, c,
			       "failed to connect to %s: %s",
			       net_addr_str(&c->server), strerror(errno));
	return false;
}

/* Servers identify sessions by ID regardless of the address, SIP022 3.2.4, so
 * the session continues. Servers with a separate socket for each address will
 * create a new one.
 */
static bool reconnect(struct session *s)
{
	const struct sockaddr_in6 nowhere = { .sin6_family = AF_UNSPEC };

	return !connect(s->w.fd, (const void *)&nowhere, sizeof(nowhere)) &&
	       to_server(s);
}

static void on_moved(const struct client *c)
{
	struct session *s, *next;
	int i;

	for (i = 0; i < SLOTS; i++) {
		for (s = slots[i]; s; s = next) {
			next = s->chain;
			if (s->from->client == c &&
			    !where_holds(c, &s->server) && !reconnect(s))
				session_free(s);
		}
	}
}

static void client_take(struct listener *l, int i)
{
	const struct client *c = l->client;
	const struct sockaddr_in6 *from = &got.from[i];
	struct session **at = slot_by_addr(from), *s;
	struct packet k = { .payload = in[i] + PACKET_HEAD_MAX,
			    .len = got.m[i].msg_len };
	struct sockaddr_in6 *to = &k.target.addr;
	struct iovec v;

	if (!sent_to(&got.m[i].msg_hdr, to) || net_itself(c, to))
		return;
	for (s = *at; s; s = s->chain)
		if (s->from == l && same_addr(&s->peer, from))
			break;
	if (!s && !where_known(c)) {
		where_ask(c, NULL);
		return;
	}
	if (!s) {
		s = session_new(l, &c->key, at, from_server);
		if (!s)
			return;
		s->peer = *from;
		if (!to_server(s) || !watch_set(&s->w, EPOLLIN)) {
			session_free(s);
			return;
		}
	}
	timer_set(&sessions, &s->timer);
	k.session = s->id;
	k.id = s->sent++;
	v = packet_make(&c->key, &s->aead, false, &k);
	out_add(s->w.fd, NULL, NULL, v.iov_base, v.iov_len);
	out.to_server = s;
}

static void client_ready(struct watch *w, uint32_t events)
{
	struct listener *l = container_of(w, struct listener, w);
	int i, n;

	(void)events;
	n = receive(w->fd, true);
	for (i = 0; i < n; i++)
		client_take(l, i);
	out_flush();
}

static void listen_to(struct listener *l, const struct server *s,
		      const struct client *c, const struct listening *at)
{
	l->server = s;
	l->client = c;
	l->w.ready = s ? server_ready : client_ready;
	l->w.fd = net_listen(at, SOCK_DGRAM, c, s ? "server" : "client",
			     s ? s->name : c->name);
	if (s)
		net_setsockopt(l->w.fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, 1);
	if (c) {
		net_setsockopt(l->w.fd, IPPROTO_IP, IP_RECVORIGDSTADDR, 1);
		net_setsockopt(l->w.fd, IPPROTO_IPV6, IPV6_RECVORIGDSTADDR, 1);
	}
	if (!watch_set(&l->w, EPOLLIN))
		die("out of memory");
}

void udp_init(void)
{
	int i, j, n = conf.nclients;
	/* Listeners are never freed and only referenced by epoll. This pointer
	 * is for LeakSanitizer; the compiler considers it unused.
	 */
	static struct listener *all __used;
	struct listener *l;

	timers_add(&sessions);
	timers_add(&spoofs);
	where_notify(on_moved);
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
