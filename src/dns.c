// SPDX-License-Identifier: GPL-2.0-or-later
/* DNS relay. Receives the queries redirected by the programs, forwards them to
 * the resolvers of the outbound selected by the rules, and records the
 * addresses in the responses for domain(). It does no recursive resolution.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "dns: " __VA_ARGS__
#include <arpa/inet.h>
#include <errno.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <bpf/bpf.h>
#include "answers.h"
#include "cache.h"
#include "conf.h"
#include "dns.h"
#include "domain.h"
#include "message.h"
#include "records.h"
#include "relay.h"
#include "stats.h"
#include "upstream.h"
#include "worker.h"
#include "bpf/stats.h"
#include "lib/container_of.h"
#include "lib/log.h"
#include "lib/loop.h"

/* Half of the pending queries are reserved for this host. */
#define MAX_PENDING 256
#define LAN_PENDING (MAX_PENDING / 2)

/* pending UDP query */
struct pending {
	struct question question;
	bool waits;
	struct asker asker;
	struct cache_key key;
};

static void on_query(struct watch *src, uint32_t events);
static void on_connection(struct watch *src, uint32_t events);

static int flushes_fd;
static __u32 flushes_seen;
static struct watch udp = { .fd = -1, .ready = on_query };
static struct watch tcp = { .fd = -1, .ready = on_connection };
static struct pending pendings[MAX_PENDING];
static int nlan_pending;
static __u8 msg[65535];

/* Record the response, then send it. */
static void answer(const struct asker *to, __u8 *m, size_t n, __u8 out,
		   bool cached)
{
	struct answer a;
	struct ip client;

	memcpy(&client, &to->client.sin6_addr, sizeof(client));
	if (answer_read(m, n, out, cached, &a))
		answer_record(&client, &to->query, &a);
	relay_answer(udp.fd, to, m, n);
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

	bpf_map_lookup_elem(flushes_fd, &zero, &n);
	if (n != flushes_seen)
		cache_clear();
	flushes_seen = n;
}

static void on_answer(struct question *q, __u8 *m, size_t n)
{
	struct pending *p = container_of(q, struct pending, question);

	p->waits = false;
	nlan_pending -= from_device(&p->asker.query);
	if (!n)
		return;
	if (p->key.len)
		cache_put(&p->key, m, n, since_boot());
	answer(&p->asker, m, n, q->out, false);
}

/* returns NULL if there are too many pending queries */
static struct pending *free_place(bool lan)
{
	struct pending *p;

	if (lan && nlan_pending == LAN_PENDING)
		return NULL;
	for (p = pendings; p < pendings + MAX_PENDING; p++)
		if (!p->waits)
			return p;
	return NULL;
}

static struct cache_of cached_for(__u8 out, const struct asker *asker)
{
	struct cache_of of = { .out = out };

	if (conf->outs[out].original) {
		of.to = asker->to;
		of.mark = asker->mark;
	}
	return of;
}

static void on_query(struct watch *src, uint32_t events)
{
	struct asker asker;
	struct cache_key key = {};
	char name[DNS_NAME];
	size_t n, end, kept;
	struct pending *p;
	bool lan;
	__u8 out;

	(void)events;
	n = relay_receive(src->fd, &asker, msg, sizeof(msg));
	end = message_question(msg, n, name);
	if (!end)
		return;
	out = conf_route(conf, asker.query.bits | domain_bits(conf, name));
	if (!upstream_any(out)) {
		answer(&asker, msg, message_refuse(msg, end), out, false);
		return;
	}
	if (conf->dns_cache && !upstream_caches(out, &asker)) {
		forget_if_told();
		key.of = cached_for(out, &asker);
		cache_key(&key, msg, n, end);
	}
	kept = key.len ? cache_get(&key, msg, since_boot(), msg) : 0;
	if (kept) {
		answer(&asker, msg, kept, out, true);
		return;
	}
	lan = from_device(&asker.query);
	p = free_place(lan);
	if (!p) {
		stats_count(STAT_RELAY_BUSY);
		return;
	}
	p->asker = asker;
	p->key = key;
	p->question.done = on_answer;
	p->question.out = out;
	p->waits = upstream_ask(&p->question, &asker, msg, n, end);
	nlan_pending += lan && p->waits;
}

static void on_connection(struct watch *src, uint32_t events)
{
	int client = accept4(src->fd, NULL, NULL, SOCK_CLOEXEC);
	struct asker asker;

	(void)events;
	if (client < 0)
		return;
	if (relay_accepted(client, &asker))
		worker_start(client, &asker);
	close(client);
}

/* A proxy sends its replies from the original destination address. If that uses
 * the port of the relay, the bind only succeeds if the relay allows it with
 * SO_REUSEADDR. The programs prevent other processes from using this, so they
 * must be attached first.
 */
void dns_share_port(void)
{
	int on = 1;

	if (udp.fd >= 0 &&
	    setsockopt(udp.fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)))
		die("relay: %s", strerror(errno));
}

static bool set_option(int fd, int level, int name, int value)
{
	return !setsockopt(fd, level, name, &value, sizeof(value));
}

static void open_sockets(void)
{
	const int flags = SOCK_CLOEXEC | SOCK_NONBLOCK;
	int u = socket(AF_INET6, SOCK_DGRAM | flags, 0);
	int t = socket(AF_INET6, SOCK_STREAM | flags, 0);

	if (u < 0 || t < 0 || !set_option(u, IPPROTO_IPV6, IPV6_V6ONLY, 0) ||
	    !set_option(t, IPPROTO_IPV6, IPV6_V6ONLY, 0) ||
	    !relay_options(u, t) || !set_option(t, SOL_SOCKET, SO_REUSEADDR, 1))
		die("relay: %s", strerror(errno));
	udp.fd = u;
	tcp.fd = t;
}

/* Open both sockets on the given port, or a random one for 0. Returns the port,
 * or 0 on failure.
 */
static __u16 listen_on(__u16 port)
{
	struct sockaddr_in6 a = { .sin6_family = AF_INET6,
				  .sin6_port = htons(port) };
	socklen_t len = sizeof(a);

	if (bind(udp.fd, (struct sockaddr *)&a, sizeof(a)) ||
	    getsockname(udp.fd, (struct sockaddr *)&a, &len) ||
	    bind(tcp.fd, (struct sockaddr *)&a, sizeof(a)) ||
	    listen(tcp.fd, 64))
		return 0;
	return ntohs(a.sin6_port);
}

/* Reuse the previous port, so that connected sockets keep working, or choose a
 * free one. Only packets redirected by the programs are accepted on it. UDP
 * queries are answered from the cache if enabled.
 */
__u16 dns_start(__u16 before, int flushes, void (*release)(void))
{
	int tries;
	__u16 port;

	flushes_fd = flushes;
	if (conf->dns_cache) {
		cache_init(conf->dns_cache);
		bpf_map_lookup_elem(flushes_fd, &(__u32){ 0 }, &flushes_seen);
	}
	answers_init();
	upstream_init();
	workers_init(release);
	for (tries = 0; tries < 16; tries++) {
		open_sockets();
		if (before && !tries)
			dns_share_port();
		port = listen_on(tries ? 0 : before);
		if (port) {
			relay_listening(udp.fd, tcp.fd);
			if (!watch_set(&udp, EPOLLIN) ||
			    !watch_set(&tcp, EPOLLIN))
				die("relay: %s", strerror(errno));
			pr_info("listening on port %u, UDP and TCP, cache size %u",
				port, conf->dns_cache);
			return port;
		}
		close(udp.fd);
		close(tcp.fd);
	}
	die("relay: no port available for both UDP and TCP");
}
