// SPDX-License-Identifier: GPL-2.0-or-later
/* DNS relay. Receives the hijacked queries, forwards them to the resolvers of
 * the outbound selected by the rules, and records the addresses in the
 * responses for domain(). It does no recursive resolution.
 *
 * Like a proxy, it receives packets with their original destination, which the
 * responses are sent from.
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
#include "address.h"
#include "answers.h"
#include "cache.h"
#include "conf.h"
#include "dns.h"
#include "domain.h"
#include "entry.h"
#include "message.h"
#include "rawip.h"
#include "records.h"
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

/* Address of a client, and the address of the server that it asked. */
struct asker {
	struct endpoint at;
	struct endpoint asked;
	struct dns_query_src query;
};

/* pending UDP query */
struct pending {
	struct question question;
	bool waits;
	struct asker asker;
	struct cache_key key;
};

static void on_query(struct watch *src, uint32_t events);
static void on_connection(struct watch *src, uint32_t events);

static struct dns_maps maps;
static __u32 flushes_seen;
static struct watch udp = { .fd = -1, .ready = on_query };
static struct watch tcp = { .fd = -1, .ready = on_connection };
static struct rawip answers;
static struct pending pendings[MAX_PENDING];
static int nlan_pending;
static __u8 msg[65535];

/* number: see struct flow */
static bool asked_by(__u32 number, struct dns_query_src *query)
{
	if (noted_read(maps.dns_query_src, &number, query))
		return true;
	stats_count(STAT_RELAY_UNKNOWN);
	return false;
}

/* Record the response, then send it. If it is too large, the client repeats the
 * query over TCP.
 */
static void answer(const struct asker *to, __u8 *m, size_t n, __u8 out,
		   bool cached)
{
	const __u32 ifindex = to->query.ifindex ?: to->query.bound;
	char name[DNS_NAME];
	struct iovec data;
	struct answer a;

	if (answer_read(m, n, out, cached, &a))
		answer_record(&to->at.ip, &to->query, &a);
	data = (struct iovec){ m, n };
	if (rawip_send_datagram(&answers, &to->asked, &to->at, &data,
				ifindex) ||
	    errno != EMSGSIZE)
		return;
	data.iov_len = message_truncate(m, message_question(m, n, name));
	rawip_send_datagram(&answers, &to->asked, &to->at, &data, ifindex);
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

	bpf_map_lookup_elem(maps.flushes, &zero, &n);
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
		     CMSG_SPACE(sizeof(__u32))];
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

static void on_connection(struct watch *src, uint32_t events)
{
	struct sockaddr_in6 from = {};
	socklen_t len = sizeof(from);
	int client =
		accept4(src->fd, (struct sockaddr *)&from, &len, SOCK_CLOEXEC);
	struct dns_query_src query;
	struct sock_info info;
	struct endpoint at;

	(void)events;
	if (client < 0)
		return;
	at = endpoint_of(&from);
	if (!bpf_map_lookup_elem(maps.sock_info, &client, &info) &&
	    asked_by(info.number, &query))
		worker_start(client, &at.ip, &query);
	close(client);
}

static bool set_option(int fd, int level, int name, int value)
{
	return !setsockopt(fd, level, name, &value, sizeof(value));
}

/* Let the programs recognize a socket of the relay. remote: it sends packets
 * from addresses of other hosts.
 */
static void mark_socket(int fd, bool remote)
{
	const struct sock_info info = { .kind = SOCK_NETNS_OTHER,
					.relay = 1,
					.remote = remote };

	if (bpf_map_update_elem(maps.sock_info, &fd, &info, BPF_ANY))
		die("map sock_info: %s", strerror(errno));
}

/* The sockets are bound to a loopback address, because the programs deliver the
 * packets regardless of it, and proxies must be able to bind to any port of
 * another host. An IPv6 address would exclude IPv4.
 */
static int open_socket(int type)
{
	struct sockaddr_in6 a = { .sin6_family = AF_INET6,
				  .sin6_addr.s6_addr32 = {
					  [2] = MAPPED,
					  [3] = htonl(INADDR_LOOPBACK) } };
	int fd = socket(AF_INET6, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);

	if (fd < 0 || !set_option(fd, IPPROTO_IPV6, IPV6_V6ONLY, 0) ||
	    !set_option(fd, IPPROTO_IPV6, IPV6_TRANSPARENT, 1) ||
	    bind(fd, (struct sockaddr *)&a, sizeof(a)))
		die("relay: %s", strerror(errno));
	mark_socket(fd, false);
	return fd;
}

/* Deliver flows to the socket. */
static void register_socket(int fd, bool is_udp)
{
	const __u32 place = OUT_RELAY * 2 + is_udp;
	const __u64 value = fd;

	if (bpf_map_update_elem(maps.proxy_socks, &place, &value, BPF_ANY))
		die("map proxy_socks: %s", strerror(errno));
}

void dns_start(const struct dns_maps *m, void (*release)(void))
{
	maps = *m;
	if (conf->dns_cache) {
		cache_init(conf->dns_cache);
		bpf_map_lookup_elem(maps.flushes, &(__u32){ 0 }, &flushes_seen);
	}
	answers_init();
	upstream_init(maps.sock_info);
	workers_init(maps.sock_info, release);
	rawip_open(&answers);
	mark_socket(answers.v4, true);
	if (answers.v6 >= 0)
		mark_socket(answers.v6, true);
	udp.fd = open_socket(SOCK_DGRAM);
	tcp.fd = open_socket(SOCK_STREAM);
	if (!set_option(udp.fd, IPPROTO_IP, IP_RECVORIGDSTADDR, 1) ||
	    !set_option(udp.fd, IPPROTO_IPV6, IPV6_RECVORIGDSTADDR, 1) ||
	    !set_option(udp.fd, SOL_SOCKET, SO_RCVPRIORITY, 1) ||
	    listen(tcp.fd, 64) || !watch_set(&udp, EPOLLIN) ||
	    !watch_set(&tcp, EPOLLIN))
		die("relay: %s", strerror(errno));
	register_socket(udp.fd, true);
	register_socket(tcp.fd, false);
	pr_info("relay started, cache size %u", conf->dns_cache);
}
