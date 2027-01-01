// SPDX-License-Identifier: GPL-2.0-or-later
/* DNS relay. Receives the hijacked queries, forwards them to the resolvers of
 * the outbound selected by the rules, and records the addresses in the
 * responses for domain(). It does no recursive resolution.
 *
 * Like a proxy, it receives packets with their original destination, which the
 * responses are sent from. It is a separate process without privileges, because
 * it parses data from the LAN and the internet.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "dns: " __VA_ARGS__
#include <arpa/inet.h>
#include <errno.h>
#include <malloc.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <bpf/bpf.h>
#include "address.h"
#include "answers.h"
#include "cache.h"
#include "conf.h"
#include "domain.h"
#include "entry.h"
#include "fault.h"
#include "frame.h"
#include "message.h"
#include "privileges.h"
#include "rawip.h"
#include "records.h"
#include "relay.h"
#include "stats.h"
#include "upstream.h"
#include "bpf/stats.h"
#include "lib/compiler.h"
#include "lib/container_of.h"
#include "lib/log.h"
#include "lib/loop.h"
#include "lib/sandbox.h"

/* Half of the pending queries and of the connections are reserved for this
 * host.
 */
#define MAX_PENDING 256
#define MAX_STREAMS 32
/* in seconds, for a client to send a query or to receive a response */
#define STREAM_TIMEOUT 5

/* Address of a client, and the address of the server that it asked. */
struct asker {
	struct endpoint at;
	struct endpoint asked;
	struct dns_query_src query;
};

/* TCP connection of a client, which is either receiving a query, waiting for
 * the response, or sending it.
 */
struct stream {
	struct watch client;
	struct timer timer;
	struct garbage garbage;
	struct asker asker;
	bool sending;
	struct frame frame;
};

/* A query. stream: the connection that it arrived on, or NULL. */
struct request {
	struct question question;
	struct asker asker;
	struct cache_key key;
	struct stream *stream;
	bool pending;
};

/* Number of pending queries or connections, and how many are from the LAN. */
struct usage {
	int n, lan;
};

static void on_query(struct watch *src, uint32_t events);
static void on_connection(struct watch *src, uint32_t events);
static void on_late(struct timer *t);

static struct relay_fds fds;
static __u32 flushes_seen;
static struct watch udp = { .ready = on_query };
static struct watch tcp = { .ready = on_connection };
static struct watch parent;
static struct timers slow = { .ms = STREAM_TIMEOUT * 1000, .fire = on_late };
static struct request requests[MAX_PENDING];
static struct usage pending, streams;
static __u8 msg[65535];

/* Returns false if there are too many. */
static bool use(struct usage *u, int max, const struct dns_query_src *query)
{
	const bool lan = from_device(query);

	if (u->n == max || (lan && u->lan == max / 2)) {
		stats_count(STAT_RELAY_BUSY);
		return false;
	}
	u->n++;
	u->lan += lan;
	return true;
}

static void unuse(struct usage *u, const struct dns_query_src *query)
{
	u->n--;
	u->lan -= from_device(query);
}

/* number: see struct flow */
static bool asked_by(__u32 number, struct dns_query_src *query)
{
	if (noted_read(fds.dns_query_src, &number, query))
		return true;
	stats_count(STAT_RELAY_UNKNOWN);
	return false;
}

/* If the response is too large, the client repeats the query over TCP. */
static void send_datagram(const struct asker *to, __u8 *m, size_t n)
{
	const __u32 ifindex = to->query.ifindex ?: to->query.bound;
	struct iovec data = { m, n };
	char name[DNS_NAME];

	if (rawip_send_datagram(&fds.answers, &to->asked, &to->at, &data,
				ifindex) ||
	    errno != EMSGSIZE)
		return;
	data.iov_len = message_truncate(m, message_question(m, n, name));
	rawip_send_datagram(&fds.answers, &to->asked, &to->at, &data, ifindex);
}

static void stream_close(struct stream *s)
{
	timer_stop(&slow, &s->timer);
	watch_close(&s->client);
	unuse(&streams, &s->asker.query);
	loop_free(&s->garbage, s);
}

static void on_late(struct timer *t)
{
	stream_close(container_of(t, struct stream, timer));
}

/* Wait until the client has sent or received a message. */
static void stream_turn(struct stream *s, bool sending)
{
	s->sending = sending;
	timer_set(&slow, &s->timer);
	if (!watch_set(&s->client, sending ? EPOLLOUT : EPOLLIN))
		stream_close(s);
}

static void stream_answer(struct stream *s, const __u8 *m, size_t n)
{
	if (m != s->frame.m)
		memcpy(s->frame.m, m, n);
	frame_set(&s->frame, n);
	stream_turn(s, true);
}

/* Record the response, then send it. */
static void answer(const struct request *r, __u8 *m, size_t n, __u8 out,
		   bool cached)
{
	struct answer a;

	if (answer_read(m, n, out, cached, &a))
		answer_record(&r->asker.at.ip, &r->asker.query, &a);
	if (r->stream)
		stream_answer(r->stream, m, n);
	else
		send_datagram(&r->asker, m, n);
}

/* Clock of the cache, includes time spent in suspend. */
static time_t since_boot(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_BOOTTIME, &ts);
	return ts.tv_sec;
}

/* `bpfroute flush` also clears the cache. */
static void forget_if_told(void)
{
	__u32 zero = 0, n = flushes_seen;

	bpf_map_lookup_elem(fds.records.flushes, &zero, &n);
	if (n != flushes_seen)
		cache_clear();
	flushes_seen = n;
}

static void on_answer(struct question *q, __u8 *m, size_t n)
{
	struct request *r = container_of(q, struct request, question);

	r->pending = false;
	unuse(&pending, &r->asker.query);
	if (!n) {
		if (r->stream)
			stream_close(r->stream);
		return;
	}
	if (r->key.len)
		cache_put(&r->key, m, n, since_boot());
	answer(r, m, n, q->out, false);
}

/* Forward a query to a resolver. Returns false if that is not possible. */
static bool forward(const struct request *r, __u8 out, __u8 *m, size_t n,
		    size_t end)
{
	struct request *p = requests;

	if (!use(&pending, MAX_PENDING, &r->asker.query))
		return false;
	while (p->pending)
		p++;
	*p = *r;
	p->question.done = on_answer;
	p->question.frame = r->stream ? &r->stream->frame : NULL;
	p->pending = upstream_ask(&p->question, out, m, n, end);
	if (!p->pending)
		unuse(&pending, &r->asker.query);
	return p->pending;
}

/* Process a query in m, which has room for a response of maximum size. Returns
 * false if there will be no response.
 */
static bool handle(struct request *r, __u8 *m, size_t n)
{
	char name[DNS_NAME];
	size_t end = message_question(m, n, name), kept = 0;
	__u8 out;

	if (!end)
		return false;
	out = conf_route(conf, r->asker.query.bits | domain_bits(conf, name));
	if (!upstream_any(out)) {
		answer(r, m, message_refuse(m, end), out, false);
		return true;
	}
	if (conf->dns_cache && !upstream_caches(out)) {
		forget_if_told();
		r->key.out = out;
		cache_key(&r->key, m, n, end);
		if (r->stream)
			r->key.room = FRAME_MAX;
	}
	if (r->key.len)
		kept = cache_get(&r->key, m, since_boot(), m);
	if (!kept)
		return forward(r, out, m, n, end);
	answer(r, m, kept, out, true);
	return true;
}

static struct endpoint endpoint_of(const struct sockaddr_in6 *a)
{
	struct endpoint e = { .port = a->sin6_port };

	memcpy(&e.ip, &a->sin6_addr, sizeof(e.ip));
	return e;
}

static void read_control(struct msghdr *mh, struct asker *asker, __u32 *number)
{
	struct sockaddr_in6 to6;
	struct sockaddr_in to4;
	struct cmsghdr *cm;

	for (cm = CMSG_FIRSTHDR(mh); cm; cm = CMSG_NXTHDR(mh, cm)) {
		if (cm->cmsg_level == IPPROTO_IPV6 &&
		    cm->cmsg_type == IPV6_ORIGDSTADDR) {
			memcpy(&to6, CMSG_DATA(cm), sizeof(to6));
			asker->asked = endpoint_of(&to6);
		} else if (cm->cmsg_level == IPPROTO_IP &&
			   cm->cmsg_type == IP_ORIGDSTADDR) {
			memcpy(&to4, CMSG_DATA(cm), sizeof(to4));
			asker->asked = (struct endpoint){
				.ip = { { 0, 0, MAPPED, to4.sin_addr.s_addr } },
				.port = to4.sin_port,
			};
		} else if (cm->cmsg_level == SOL_SOCKET &&
			   cm->cmsg_type == SO_PRIORITY) {
			memcpy(number, CMSG_DATA(cm), sizeof(*number));
		}
	}
}

/* Read the next query into msg. Returns 0 if there is none or its sender is
 * unknown.
 */
static size_t receive(struct asker *asker)
{
	char control[CMSG_SPACE(sizeof(struct sockaddr_in6)) +
		     CMSG_SPACE(
			     sizeof(__u32))] __aligned(alignof(struct cmsghdr));
	struct iovec iov = { msg, sizeof(msg) };
	struct sockaddr_in6 from;
	struct msghdr mh = { .msg_name = &from,
			     .msg_namelen = sizeof(from),
			     .msg_iov = &iov,
			     .msg_iovlen = 1,
			     .msg_control = control,
			     .msg_controllen = sizeof(control) };
	ssize_t n = recvmsg(udp.fd, &mh, MSG_DONTWAIT);
	__u32 number = 0;

	if (n < MESSAGE_HEAD || mh.msg_namelen != sizeof(from) || msg[2] & 0x80)
		return 0;
	asker->at = endpoint_of(&from);
	read_control(&mh, asker, &number);
	return asked_by(number, &asker->query) ? n : 0;
}

static void on_query(struct watch *src, uint32_t events)
{
	struct request r = {};
	size_t n = receive(&r.asker);

	(void)src;
	(void)events;
	if (n)
		handle(&r, msg, n);
}

static void on_client(struct watch *w, uint32_t events)
{
	struct stream *s = container_of(w, struct stream, client);
	struct request r = { .asker = s->asker, .stream = s };
	enum frame_result got = s->sending ? frame_send(w->fd, &s->frame) :
					     frame_receive(w->fd, &s->frame);

	(void)events;
	if (got == FRAME_PARTIAL)
		return;
	if (got == FRAME_FAILED) {
		stream_close(s);
	} else if (s->sending) {
		s->frame.done = 0;
		stream_turn(s, false);
	} else {
		timer_stop(&slow, &s->timer);
		watch_set(w, 0);
		if (!handle(&r, s->frame.m, frame_length(&s->frame)))
			stream_close(s);
	}
}

static void on_connection(struct watch *src, uint32_t events)
{
	struct sockaddr_in6 from = {};
	socklen_t len = sizeof(from);
	int fd = accept4(src->fd, (struct sockaddr *)&from, &len,
			 SOCK_CLOEXEC | SOCK_NONBLOCK);
	struct asker asker = { .at = endpoint_of(&from) };
	struct sock_info info;
	struct stream *s;

	(void)events;
	if (fd < 0)
		return;
	if (bpf_map_lookup_elem(fds.sock_info, &fd, &info) ||
	    !asked_by(info.number, &asker.query) ||
	    !use(&streams, MAX_STREAMS, &asker.query)) {
		close(fd);
		return;
	}
	s = malloc(sizeof(*s));
	if (!s)
		die("out of memory");
	/* the message is not initialized, so that it only uses memory as needed
	 */
	memset(s, 0, offsetof(struct stream, frame.m));
	s->client = (struct watch){ .fd = fd, .ready = on_client };
	s->asker = asker;
	stream_turn(s, false);
}

static void on_parent(struct watch *w, uint32_t events)
{
	(void)w;
	(void)events;
	/* the daemon has ended */
	_exit(0);
}

static void confine(void)
{
	static const int calls[] = {
		SYS_epoll_pwait,
		SYS_epoll_ctl,
		SYS_socket,
		SYS_accept4,
		SYS_connect,
		SYS_close,
		SYS_recvfrom,
		SYS_sendto,
		SYS_recvmsg,
		SYS_sendmsg,
		SYS_write,
		SYS_bpf,
#ifdef SYS_epoll_wait
		SYS_epoll_wait,
#endif
		/* required by glibc */
		SYS_brk,
		SYS_mmap,
		SYS_munmap,
		SYS_mremap,
		SYS_madvise,
		SYS_futex,
		SYS_getrandom,
		SYS_clock_gettime,
		SYS_restart_syscall,
		SYS_rt_sigreturn,
		SYS_rt_sigprocmask,
		SYS_getpid,
		SYS_gettid,
		SYS_tgkill,
		SYS_exit_group,
	};

	privileges_user(conf->dns_uid, 0);
	sandbox_files(NULL, 0, 0);
	sandbox_no_capabilities();
	sandbox_calls(calls, ARRAY_SIZE(calls));
}

void __noreturn relay_run(const struct relay_fds *given)
{
	fds = *given;
	loop_init();
	timers_add(&slow);
	if (conf->dns_cache)
		cache_init(conf->dns_cache);
	bpf_map_lookup_elem(fds.records.flushes, &(__u32){ 0 }, &flushes_seen);
	records_init(&fds.records);
	answers_init(fds.notes);
	fault_maps(fds.outbounds, fds.proxy_socks, fds.exits);
	upstream_init(fds.sock_info);
	udp.fd = fds.udp;
	tcp.fd = fds.tcp;
	parent = (struct watch){ .fd = fds.parent, .ready = on_parent };
	if (!watch_set(&udp, EPOLLIN) || !watch_set(&tcp, EPOLLIN) ||
	    !watch_set(&parent, EPOLLRDHUP))
		die("failed to start");
	confine();
	malloc_trim(0);
	pr_info("relay started, cache size %u", conf->dns_cache);
	if (write(fds.parent, "", 1) != 1)
		_exit(1);
	loop_run();
}
