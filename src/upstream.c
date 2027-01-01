// SPDX-License-Identifier: GPL-2.0-or-later
/* Queries to the resolvers of an outbound: selection of the resolver,
 * connection, and validation of the responses.
 */
#define pr_fmt(...) "dns: " __VA_ARGS__
#include <arpa/inet.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <bpf/bpf.h>
#include "address.h"
#include "conf.h"
#include "fault.h"
#include "frame.h"
#include "message.h"
#include "stats.h"
#include "upstream.h"
#include "bpf/stats.h"
#include "lib/container_of.h"
#include "lib/log.h"
#include "lib/loop.h"

/* Maximum number of outstanding queries for the same question. More of them
 * would make it easier to forge a response, RFC 5452 section 5.
 */
#define SAME_QUESTION 4

static void expire(struct timer *t);

static int sock_info_fd;
static struct timers unanswered = { .ms = UPSTREAM_TIMEOUT * 1000,
				    .fire = expire };
/* current resolver of each outbound */
static __u8 next[OUT_MAX];
/* time of the last response of each resolver, and whether it has failed */
static struct health {
	int64_t answered;
	bool lost;
} health[OUT_MAX][DNS_MAX];

bool upstream_any(__u8 out)
{
	return out < conf->nouts && conf->outs[out].ndns;
}

/* current resolver */
static const struct endpoint *resolver(__u8 out)
{
	return &conf->outs[out].dns[next[out]];
}

static bool on_this_host(const struct ip *ip)
{
	const __be32 *a = ip->a;

	if (is_v4(ip))
		return ntohl(a[3]) >> 24 == 127;
	return !a[0] && !a[1] && !a[2] && a[3] == htonl(1);
}

bool upstream_caches(__u8 out)
{
	return on_this_host(&resolver(out)->ip);
}

/* IPv4 addresses are mapped. TCP connections are not complete on return. */
static int connect_to(const struct endpoint *e, __u8 out, int type)
{
	struct sock_info info = { .kind = SOCK_NETNS_SELF, .forced = out + 1 };
	struct sockaddr_in6 a = { .sin6_family = AF_INET6,
				  .sin6_port = e->port };
	int fd = socket(AF_INET6, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	int error;

	if (fd < 0)
		return -1;
	memcpy(&a.sin6_addr, &e->ip, sizeof(a.sin6_addr));
	if (!bpf_map_update_elem(sock_info_fd, &fd, &info, BPF_ANY) &&
	    (!connect(fd, (struct sockaddr *)&a, sizeof(a)) ||
	     errno == EINPROGRESS))
		return fd;
	error = errno;
	close(fd);
	errno = error;
	return -1;
}

/* Log once when a resolver fails and once when it recovers. After a failure,
 * switch to the next resolver, unless that has already happened.
 */
static void take_note(const struct question *q, int error)
{
	const struct conf_out *c = &conf->outs[q->out];
	const struct endpoint *e = &c->dns[q->at];
	struct health *h = &health[q->out][q->at];
	char text[ENDPOINT_TEXT], why[FAULT_TEXT];

	if (!error) {
		h->answered = loop_now();
		if (h->lost)
			outbound_log(LOG_INFO, c->name,
				     "resolver %s responding again",
				     endpoint_text(text, &e->ip, e->port));
		h->lost = false;
		return;
	}
	if (next[q->out] == q->at)
		next[q->out] = (q->at + 1) % c->ndns;
	/* it is working if it has answered other queries in the meantime */
	if (h->lost || (error == ETIMEDOUT && h->answered &&
			loop_now() - h->answered < unanswered.ms))
		return;
	h->lost = true;
	endpoint_text(text, &e->ip, e->port);
	if (fault_find(why, q->out, is_v4(&e->ip), c->oifname))
		outbound_log(LOG_WARNING, c->name,
			     "failed to reach resolver %s: %s", text, why);
	else if (error == ETIMEDOUT)
		outbound_log(LOG_WARNING, c->name, "resolver %s not responding",
			     text);
	else
		outbound_log(LOG_WARNING, c->name,
			     "failed to reach resolver %s: %s", text,
			     strerror(error));
}

static void finish(struct question *q, int error, __u8 *m, size_t n)
{
	take_note(q, error);
	if (error)
		stats_count(error == ETIMEDOUT ? STAT_RELAY_TIMEOUT :
						 STAT_RELAY_FAILED);
	timer_stop(&unanswered, &q->timer);
	watch_close(&q->src);
	q->done(q, m, n);
}

static void on_ready(struct watch *src, uint32_t events);

/* Connect to the first reachable resolver, starting with the current one.
 * Returns false and sets error if there is none.
 */
static bool open_any(struct question *q, int *error)
{
	const struct conf_out *c = &conf->outs[q->out];
	const int type = q->frame ? SOCK_STREAM : SOCK_DGRAM;
	int fd;

	for (; q->left; q->left--, q->at = (q->at + 1) % c->ndns) {
		fd = connect_to(&c->dns[q->at], q->out, type);
		q->src = (struct watch){ .fd = fd, .ready = on_ready };
		if (fd >= 0 &&
		    watch_set(&q->src, q->frame ? EPOLLOUT : EPOLLIN))
			return true;
		*error = errno;
		watch_close(&q->src);
		take_note(q, *error);
	}
	return false;
}

/* The resolver could not be reached over TCP. Nothing has been sent, so the
 * next one is tried for the same query.
 */
static void skip_resolver(struct question *q, int error)
{
	take_note(q, error);
	watch_close(&q->src);
	q->left--;
	q->at = (q->at + 1) % conf->outs[q->out].ndns;
	if (open_any(q, &error))
		timer_set(&unanswered, &q->timer);
	else
		finish(q, error, NULL, 0);
}

static bool connecting(const struct question *q)
{
	return q->frame && !q->sent && !q->frame->done;
}

static void expire(struct timer *t)
{
	struct question *q = container_of(t, struct question, timer);

	if (connecting(q))
		skip_resolver(q, ETIMEDOUT);
	else
		finish(q, ETIMEDOUT, NULL, 0);
}

/* A response must match the ID and question of the query, RFC 5452 section 9.1.
 * Error responses may omit the question.
 */
static bool answers_to(const struct question *q, const __u8 *m, size_t n)
{
	char name[DNS_NAME];
	size_t end;

	if (n < MESSAGE_HEAD || memcmp(m, q->asked, sizeof(q->asked)) ||
	    !(m[2] & 0x80))
		return false;
	if (!m[4] && !m[5])
		return m[3] & 0x0f;
	end = message_question(m, n, name);
	return end && !strcmp(name, q->name) &&
	       !memcmp(m + end - sizeof(q->type), q->type, sizeof(q->type));
}

static void on_datagram(struct question *q)
{
	static __u8 m[65535];
	ssize_t n = recv(q->src.fd, m, sizeof(m), MSG_DONTWAIT);

	if (n < 0 && errno != EAGAIN) {
		finish(q, errno, NULL, 0);
		return;
	}
	if (n < 0 || !answers_to(q, m, n))
		return;
	memcpy(m, q->id, sizeof(q->id));
	finish(q, 0, m, n);
}

static void on_stream(struct question *q)
{
	struct frame *f = q->frame;
	enum frame_result got = q->sent ? frame_receive(q->src.fd, f) :
					  frame_send(q->src.fd, f);

	if (got == FRAME_PARTIAL)
		return;
	if (got == FRAME_FAILED && connecting(q)) {
		skip_resolver(q, errno);
	} else if (got == FRAME_FAILED) {
		finish(q, errno, NULL, 0);
	} else if (!q->sent) {
		q->sent = true;
		f->done = 0;
		watch_set(&q->src, EPOLLIN);
	} else if (!answers_to(q, f->m, frame_length(f))) {
		finish(q, EBADMSG, NULL, 0);
	} else {
		memcpy(f->m, q->id, sizeof(q->id));
		finish(q, 0, f->m, frame_length(f));
	}
}

static void on_ready(struct watch *src, uint32_t events)
{
	struct question *q = container_of(src, struct question, src);

	(void)events;
	if (q->frame)
		on_stream(q);
	else
		on_datagram(q);
}

/* Responses over TCP cannot be forged. */
static bool too_many(const struct question *q)
{
	const struct question *other;
	const struct timer *t;
	int same = 0;

	for (t = unanswered.first; t; t = t->next) {
		other = container_of(t, struct question, timer);
		same += !other->frame && other->out == q->out &&
			!strcmp(other->name, q->name) &&
			!memcmp(other->type, q->type, sizeof(q->type));
	}
	return same >= SAME_QUESTION;
}

/* Save the parts that identify the question, and replace the ID. */
static void prepare(struct question *q, __u8 *m, size_t n, size_t end)
{
	message_question(m, n, q->name);
	memcpy(q->type, m + end - sizeof(q->type), sizeof(q->type));
	memcpy(q->id, m, sizeof(q->id));
	if (getrandom(q->asked, sizeof(q->asked), 0) != sizeof(q->asked))
		die("getrandom: %s", strerror(errno));
	memcpy(m, q->asked, sizeof(q->asked));
}

bool upstream_ask(struct question *q, __u8 out, __u8 *m, size_t n, size_t end)
{
	int error = 0;

	q->out = out;
	q->at = next[out];
	q->left = conf->outs[out].ndns;
	q->sent = false;
	prepare(q, m, n, end);
	if (!q->frame && too_many(q)) {
		stats_count(STAT_RELAY_BUSY);
		return false;
	}
	if (q->frame)
		frame_set(q->frame, n);
	if (!open_any(q, &error)) {
		stats_count(STAT_RELAY_FAILED);
		return false;
	}
	if (!q->frame && send(q->src.fd, m, n, 0) != (ssize_t)n) {
		watch_close(&q->src);
		stats_count(STAT_RELAY_FAILED);
		return false;
	}
	timer_set(&unanswered, &q->timer);
	return true;
}

void upstream_init(int sock_info)
{
	sock_info_fd = sock_info;
	timers_add(&unanswered);
}
