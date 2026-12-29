// SPDX-License-Identifier: GPL-2.0-or-later
/* How the relay asks the resolvers of an outbound: which one is next, the way to
 * it, and which message is its answer.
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
#include "message.h"
#include "stats.h"
#include "upstream.h"
#include "bpf/stats.h"
#include "lib/container_of.h"
#include "lib/log.h"
#include "lib/loop.h"

/* Queries of one question that wait for an answer at once: a forged answer that
 * fits one of them is enough, RFC 5452 5.
 */
#define SAME_QUESTION 4

static void expire(struct timer *t);

static int sock_info_fd;
static struct timers unanswered = { .ms = UPSTREAM_TIMEOUT * 1000,
				    .fire = expire };
static unsigned int resolver_at[OUT_MAX];

bool upstream_any(__u8 out)
{
	return out < conf->nouts && conf->outs[out].ndns;
}

/* the one that is asked next */
static const struct endpoint *resolver(__u8 out)
{
	const struct conf_out *o = &conf->outs[out];

	return &o->dns[resolver_at[out] % o->ndns];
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

static int connect_to(const struct endpoint *e, __u8 out, int type)
{
	struct sock_info info = { .kind = SOCK_NETNS_SELF, .forced = out + 1 };
	struct sockaddr_in6 a6 = { .sin6_family = AF_INET6,
				   .sin6_port = e->port };
	struct sockaddr_in a4 = { .sin_family = AF_INET,
				  .sin_port = e->port,
				  .sin_addr.s_addr = e->ip.a[3] };
	bool v4 = is_v4(&e->ip);
	int fd = socket(v4 ? AF_INET : AF_INET6, type | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	memcpy(&a6.sin6_addr, &e->ip, sizeof(a6.sin6_addr));
	if (bpf_map_update_elem(sock_info_fd, &fd, &info, BPF_ANY) ||
	    connect(fd, v4 ? (struct sockaddr *)&a4 : (struct sockaddr *)&a6,
		    v4 ? sizeof(a4) : sizeof(a6))) {
		close(fd);
		return -1;
	}
	return fd;
}

/* to the first that there is a way to */
static int connect_any(__u8 out, int type)
{
	unsigned int left = conf->outs[out].ndns;
	int fd = -1;

	while (left-- && (fd = connect_to(resolver(out), out, type)) < 0)
		resolver_at[out]++;
	if (fd < 0)
		stats_count(STAT_RELAY_FAILED);
	return fd;
}

int upstream_connect(__u8 out)
{
	return connect_any(out, SOCK_STREAM);
}

static void finish(struct question *q, __u8 *m, size_t n)
{
	timer_stop(&unanswered, &q->timer);
	watch_close(&q->src);
	q->done(q, m, n);
}

/* A resolver that did not answer in time: the next query goes to the next. */
static void expire(struct timer *t)
{
	struct question *q = container_of(t, struct question, timer);

	resolver_at[q->out]++;
	stats_count(STAT_RELAY_TIMEOUT);
	finish(q, NULL, 0);
}

/* RFC 5452 9.1: an answer has the ID and the question of the query. One that a
 * server cannot read may come back without its question.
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

static void on_reply(struct watch *src, uint32_t events)
{
	struct question *q = container_of(src, struct question, src);
	static __u8 m[65535];
	ssize_t n = recv(src->fd, m, sizeof(m), MSG_DONTWAIT);

	(void)events;
	if (n < 0 && errno != EAGAIN) {
		stats_count(STAT_RELAY_FAILED);
		finish(q, NULL, 0);
	}
	if (n < 0 || !answers_to(q, m, n))
		return;
	memcpy(m, q->id, sizeof(q->id));
	finish(q, m, n);
}

static bool too_many(const struct question *q)
{
	const struct question *other;
	const struct timer *t;
	int same = 0;

	for (t = unanswered.first; t; t = t->next) {
		other = container_of(t, struct question, timer);
		same += other->out == q->out && !strcmp(other->name, q->name) &&
			!memcmp(other->type, q->type, sizeof(q->type));
	}
	return same >= SAME_QUESTION;
}

bool upstream_ask(struct question *q, __u8 out, __u8 *m, size_t n, size_t end)
{
	int fd;

	q->out = out;
	message_question(m, n, q->name);
	memcpy(q->type, m + end - sizeof(q->type), sizeof(q->type));
	if (too_many(q)) {
		stats_count(STAT_RELAY_BUSY);
		return false;
	}
	fd = connect_any(out, SOCK_DGRAM | SOCK_NONBLOCK);
	if (fd < 0)
		return false;
	memcpy(q->id, m, sizeof(q->id));
	if (getrandom(q->asked, sizeof(q->asked), 0) != sizeof(q->asked))
		die("getrandom: %s", strerror(errno));
	memcpy(m, q->asked, sizeof(q->asked));
	q->src = (struct watch){ .fd = fd, .ready = on_reply };
	if (send(fd, m, n, 0) != (ssize_t)n || !watch_set(&q->src, EPOLLIN)) {
		watch_close(&q->src);
		stats_count(STAT_RELAY_FAILED);
		return false;
	}
	timer_set(&unanswered, &q->timer);
	return true;
}

void upstream_moved(int sock_info)
{
	sock_info_fd = sock_info;
}

void upstream_init(int sock_info)
{
	sock_info_fd = sock_info;
	timers_add(&unanswered);
}
