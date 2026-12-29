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
#include "entry.h"
#include "message.h"
#include "records.h"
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

/* who sent a query, and to which address of this host */
struct asker {
	struct sockaddr_in6 at;
	struct in6_pktinfo local;
	struct dns_query_src query;
};

/* A query over UDP that waits for its answer. */
struct pending {
	struct question question;
	bool waits;
	struct asker asker;
	struct cache_key key;
};

static void on_query(struct watch *src, uint32_t events);
static void on_connection(struct watch *src, uint32_t events);

static int sock_info_fd;
static int dns_query_src_fd;
static int flushes_fd;
static __u32 flushes_seen;
static struct watch udp = { .fd = -1, .ready = on_query };
static struct watch tcp = { .fd = -1, .ready = on_connection };
static struct pending pendings[MAX_PENDING];
static int nlan_pending;
static __u8 msg[65535];

static bool asked_by(const struct dns_query_key *key,
		     struct dns_query_src *query)
{
	if (key->number && noted_take(dns_query_src_fd, key, query))
		return true;
	stats_count(STAT_RELAY_UNKNOWN);
	return false;
}

/* Records what is in the message, then sends it. */
static void answer(const struct asker *to, __u8 *m, size_t n, __u8 out,
		   bool cached)
{
	char control[CMSG_SPACE(sizeof(struct in6_pktinfo))] = {};
	struct iovec iov = { m, n };
	struct msghdr mh = { .msg_name = (void *)&to->at,
			     .msg_namelen = sizeof(to->at),
			     .msg_iov = &iov,
			     .msg_iovlen = 1,
			     .msg_control = control,
			     .msg_controllen = sizeof(control) };
	struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
	struct in6_pktinfo info = { .ipi6_addr = to->local.ipi6_addr };
	struct answer a;
	struct ip client;

	memcpy(&client, &to->at.sin6_addr, sizeof(client));
	if (answer_read(m, n, out, cached, &a))
		answer_record(&client, &to->query, &a);

	/* the same address may be on every link */
	if (IN6_IS_ADDR_LINKLOCAL(&info.ipi6_addr))
		info.ipi6_ifindex = to->local.ipi6_ifindex;
	cm->cmsg_level = IPPROTO_IPV6;
	cm->cmsg_type = IPV6_PKTINFO;
	cm->cmsg_len = CMSG_LEN(sizeof(info));
	memcpy(CMSG_DATA(cm), &info, sizeof(info));
	sendmsg(udp.fd, &mh, MSG_DONTWAIT);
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

/* The next query, into msg; 0 if there is none or nobody knows whose it is. */
static size_t receive(struct asker *asker)
{
	char control[CMSG_SPACE(sizeof(struct in6_pktinfo)) +
		     CMSG_SPACE(sizeof(__u32))];
	struct iovec iov = { msg, sizeof(msg) };
	struct msghdr mh = { .msg_name = &asker->at,
			     .msg_namelen = sizeof(asker->at),
			     .msg_iov = &iov,
			     .msg_iovlen = 1,
			     .msg_control = control,
			     .msg_controllen = sizeof(control) };
	struct dns_query_key asked = { .proto = IPPROTO_UDP };
	ssize_t n = recvmsg(udp.fd, &mh, MSG_DONTWAIT);
	struct cmsghdr *cm;

	if (n < MESSAGE_HEAD || mh.msg_namelen != sizeof(asker->at) ||
	    msg[2] & 0x80)
		return 0;
	for (cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
		if (cm->cmsg_level == IPPROTO_IPV6 &&
		    cm->cmsg_type == IPV6_PKTINFO)
			memcpy(&asker->local, CMSG_DATA(cm),
			       sizeof(asker->local));
		else if (cm->cmsg_level == SOL_SOCKET &&
			 cm->cmsg_type == SO_PRIORITY)
			memcpy(&asked.number, CMSG_DATA(cm),
			       sizeof(asked.number));
	}
	return asked_by(&asked, &asker->query) ? n : 0;
}

static void on_query(struct watch *src, uint32_t events)
{
	struct asker asker = {};
	struct cache_key key = {};
	char name[DNS_NAME];
	size_t n, end, kept;
	struct pending *p;
	bool lan;
	__u8 out;

	(void)src;
	(void)events;
	n = receive(&asker);
	end = message_question(msg, n, name);
	if (!end)
		return;
	out = conf_route(conf, asker.query.bits | domain_bits(conf, name));
	if (!upstream_any(out)) {
		answer(&asker, msg, message_refuse(msg, end), out, false);
		return;
	}
	if (conf->dns_cache && !upstream_caches(out)) {
		forget_if_told();
		key.out = out;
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
	p->waits = upstream_ask(&p->question, out, msg, n, end);
	nlan_pending += lan && p->waits;
}

/* the connection's two ends and what its first packet began with */
static bool connected_by(int client, struct dns_query_key *key)
{
	struct sockaddr_in6 peer, local;
	socklen_t len = sizeof(peer), local_len = sizeof(local);
	struct sock_info info;

	if (getpeername(client, (struct sockaddr *)&peer, &len) ||
	    getsockname(client, (struct sockaddr *)&local, &local_len) ||
	    bpf_map_lookup_elem(sock_info_fd, &client, &info))
		return false;
	*key = (struct dns_query_key){ .port = peer.sin6_port,
				       .proto = IPPROTO_TCP,
				       .number = info.isn };
	memcpy(&key->from, &peer.sin6_addr, sizeof(key->from));
	memcpy(&key->to, &local.sin6_addr, sizeof(key->to));
	return true;
}

static void on_connection(struct watch *src, uint32_t events)
{
	int client = accept4(src->fd, NULL, NULL, SOCK_CLOEXEC);
	struct dns_query_key key;
	struct dns_query_src query;

	(void)events;
	if (client < 0)
		return;
	if (connected_by(client, &key) && asked_by(&key, &query))
		worker_start(client, &key.from, &query);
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
	udp.fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	tcp.fd =
		socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (udp.fd < 0 || tcp.fd < 0 ||
	    !set_option(udp.fd, IPPROTO_IPV6, IPV6_V6ONLY, 0) ||
	    !set_option(tcp.fd, IPPROTO_IPV6, IPV6_V6ONLY, 0) ||
	    !set_option(udp.fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, 1) ||
	    !set_option(udp.fd, SOL_SOCKET, SO_RCVPRIORITY, 1) ||
	    !set_option(tcp.fd, SOL_SOCKET, SO_REUSEADDR, 1))
		die("relay: %s", strerror(errno));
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
__u16 dns_start(__u16 before, int sock_info, int dns_query_src, int flushes,
		void (*release)(void))
{
	int tries;
	__u16 port;

	sock_info_fd = sock_info;
	dns_query_src_fd = dns_query_src;
	flushes_fd = flushes;
	if (conf->dns_cache) {
		cache_init(conf->dns_cache);
		bpf_map_lookup_elem(flushes_fd, &(__u32){ 0 }, &flushes_seen);
	}
	answers_init();
	upstream_init(sock_info);
	workers_init(sock_info, release);
	for (tries = 0; tries < 16; tries++) {
		open_sockets();
		if (before && !tries)
			dns_share_port();
		port = listen_on(tries ? 0 : before);
		if (port) {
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
