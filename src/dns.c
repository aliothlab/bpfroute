// SPDX-License-Identifier: GPL-2.0-or-later
/* The relay: takes the queries that the programs send to it, passes each to
 * the resolvers of the outbound that the rules choose, and records the
 * addresses in the answers for domain(). It resolves nothing itself.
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

/* Half of what the relay can have open at once is this host's alone, however
 * many queries come from others.
 */
#define MAX_PENDING 256
#define LAN_PENDING (MAX_PENDING / 2)

/* A query over UDP that waits for its answer. */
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

/* Records what is in the message, then sends it. */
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

/* The cache's clock: the time asleep counts. */
static time_t since_boot(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_BOOTTIME, &ts);
	return ts.tv_sec;
}

/* `bpfroute flush` empties the cache as well. */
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

/* NULL if there are too many */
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

/* A proxy answers from the address and port the client spoke to: it can bind
 * them only if whoever has a port of that number on every address allows it.
 * The programs in the kernel see to it that nobody else profits from this, so
 * they have to be attached.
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

/* Both sockets on this port, or on one that the kernel picks for 0; the port, or
 * 0 if one of them cannot have it.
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

/* The relay listens for both protocols on the port it had before, so that the
 * sockets connected to it go on, or on one the kernel picks, that nobody else
 * has; only what the programs sent there reaches it. Queries over UDP are
 * answered from the cache when the configuration asks for one.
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
	die("relay: no port is free for both UDP and TCP");
}
