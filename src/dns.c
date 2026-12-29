// SPDX-License-Identifier: GPL-2.0-or-later
/* The relay: takes the queries that the programs send to it, passes each to
 * the resolvers of the outbound that the rules choose, and records the
 * addresses in the answers for domain(). It resolves nothing itself.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "dns: " __VA_ARGS__
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/audit.h>
#include <linux/bpf.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <bpf/bpf.h>
#include "address.h"
#include "cache.h"
#include "child.h"
#include "conf.h"
#include "domain.h"
#include "dns.h"
#include "entry.h"
#include "records.h"
#include "stats.h"
#include "bpf/stats.h"
#include "lib/compiler.h"
#include "lib/container_of.h"
#include "lib/log.h"
#include "lib/loop.h"
#include "lib/strscpy.h"

/* Half of what the relay can have open at once is this host's alone, however
 * many queries come from others.
 */
#define MAX_PENDING 256
#define LAN_PENDING (MAX_PENDING / 2)
#define MAX_WORKERS 32
#define LAN_WORKERS (MAX_WORKERS / 2)
#define MAX_ANSWERS 64
/* Queries of one question that wait for an answer at once: a forged answer that
 * fits one of them is enough, RFC 5452 5.
 */
#define SAME_PENDING 4
#define DNS_TIMEOUT 5
#define TCP_DEADLINE 15
#define REFUSED 5

enum { TYPE_A = 1, TYPE_AAAA = 28, TYPE_SVCB = 64, TYPE_HTTPS = 65 };
enum { SVCB_IPV4HINT = 4, SVCB_IPV6HINT = 6 };

/* Who has sent a query over UDP, and to which address. */
struct asker {
	struct sockaddr_in6 client;
	struct in6_pktinfo local;
	struct dns_query_src query;
};

struct pending {
	struct watch src;
	struct timer timer;
	struct asker asker;
	struct cache_key key;
	char name[DNS_NAME];
	__u8 type[4];
	__u8 id[2]; /* of who asks */
	__u8 asked[2]; /* of what this process asks: RFC 5452 9.2 */
	__u8 out;
};

/* what the relay needs of an answer */
struct answer {
	struct ip ips[MAX_ANSWERS];
	int n;
	char name[DNS_NAME];
	__u16 qtype;
	__u8 rcode;
	__u8 out;
	bool cached;
};

/* What serves one TCP connection. It tells its answers through src before it
 * passes them on.
 */
struct worker {
	struct child child;
	struct watch src;
	struct ip client;
	struct dns_query_src query;
};

static void on_query(struct watch *src, uint32_t events);
static void on_connection(struct watch *src, uint32_t events);
static void expire(struct timer *t);

static int sock_info_fd;
static int dns_query_src_fd;
static int flushes_fd;
static __u32 flushes_seen;
static struct watch udp = { .fd = -1, .ready = on_query };
static struct watch tcp = { .fd = -1, .ready = on_connection };
static struct pending pendings[MAX_PENDING];
static struct timers unanswered = { .ms = DNS_TIMEOUT * 1000, .fire = expire };
static int nlan_pending;
static struct worker workers[MAX_WORKERS];
static unsigned int resolver_at[OUT_MAX];
static void (*release)(void);
static int notes_fd = -1;
static __u8 msg[2 + 65535];

/* The name of the one question, in lower case and without the final dot,
 * and where the question ends; 0 when the message does not ask one question.
 */
static size_t question(const __u8 *m, size_t n, char *name)
{
	size_t at = 12, len = 0, i;
	bool plain = true;
	__u8 c;

	if (n < 12 || m[4] || m[5] != 1)
		return 0;
	while (at < n && m[at]) {
		if (m[at] > 63 || at + 1 + m[at] >= n ||
		    len + m[at] + 1 >= DNS_NAME)
			return 0;
		for (i = 1; i <= m[at]; i++) {
			c = m[at + i];
			if (c >= 'A' && c <= 'Z')
				c += 'a' - 'A';
			plain &= c && c != '.';
			name[len++] = c;
		}
		name[len++] = '.';
		at += 1 + m[at];
	}
	name[plain && len ? len - 1 : 0] = '\0';
	at += 5;
	return at <= n ? at : 0;
}

static __u8 decide(__u64 matched)
{
	int i;

	for (i = 0; i < conf->nroutes; i++)
		if ((matched & conf->routes[i].match) == conf->routes[i].match)
			return conf->routes[i].out;
	return OUT_REJECT;
}

static bool answered_here(__u8 out)
{
	return out < conf->nouts && conf->outs[out].ndns;
}

/* turns the query into the answer that it is refused */
static size_t refuse(__u8 *m, size_t end)
{
	m[2] = (m[2] & 0x79) | 0x80;
	m[3] = 0x80 | REFUSED;
	memset(m + 6, 0, 6);
	return end;
}

/* Only addresses of the public internet are worth an outbound of their own. */
static bool global_unicast(const struct ip *ip)
{
	__u32 a = ntohl(ip->a[3]);

	if (!is_v4(ip))
		return (ntohl(ip->a[0]) >> 29) == 1;
	return a >> 24 && a >> 24 != 10 && a >> 24 != 127 && a >> 28 < 14 &&
	       a >> 22 != (100 << 2 | 1) && a >> 16 != 0xa9fe &&
	       a >> 20 != 0xac1 && a >> 16 != 0xc0a8;
}

static size_t skip_name(const __u8 *m, size_t n, size_t at)
{
	while (at < n) {
		if (!m[at])
			return at + 1;
		if ((m[at] & 0xc0) == 0xc0)
			return at + 2;
		at += 1 + m[at];
	}
	return n + 1;
}

struct found {
	struct ip *ips;
	int n;
};

/* one address or, in a hint, several */
static void find(struct found *f, const __u8 *a, size_t n, size_t size)
{
	struct ip *ip;

	for (; n >= size && f->n < MAX_ANSWERS; n -= size, a += size) {
		ip = &f->ips[f->n++];
		*ip = (struct ip){ .a[2] = size == 4 ? MAPPED : 0 };
		memcpy(size == 4 ? &ip->a[3] : &ip->a[0], a, size);
	}
}

/* RFC 9460 2.2 and 7.3: a client may connect to a hint without asking for an
 * address. The name in the data is never compressed.
 */
static void find_hints(struct found *f, const __u8 *a, size_t n)
{
	size_t at = skip_name(a, n, 2), key, len;

	for (; at + 4 <= n; at += len) {
		key = a[at] << 8 | a[at + 1];
		len = a[at + 2] << 8 | a[at + 3];
		at += 4;
		if (at + len > n)
			return;
		if (key == SVCB_IPV4HINT)
			find(f, a + at, len, 4);
		else if (key == SVCB_IPV6HINT)
			find(f, a + at, len, 16);
	}
}

/* The addresses that a good answer holds. RFC 9460 4.2: one to a question for
 * SVCB or HTTPS has those of the servers it names beside it.
 */
static int addresses(const __u8 *m, size_t n, struct ip *ips)
{
	unsigned int questions, records, type = 0, class, len;
	struct found f = { .ips = ips };
	size_t at = 12;

	if (n < 12 || !(m[2] & 0x80) || m[3] & 0x0f)
		return 0;
	questions = m[4] << 8 | m[5];
	records = m[6] << 8 | m[7];
	while (questions--) {
		at = skip_name(m, n, at) + 4;
		if (at > n)
			return 0;
		type = m[at - 4] << 8 | m[at - 3];
	}
	if (type == TYPE_SVCB || type == TYPE_HTTPS)
		records += (m[8] << 8 | m[9]) + (m[10] << 8 | m[11]);
	while (records--) {
		at = skip_name(m, n, at);
		if (at + 10 > n)
			break;
		type = m[at] << 8 | m[at + 1];
		class = m[at + 2] << 8 | m[at + 3];
		len = m[at + 8] << 8 | m[at + 9];
		at += 10;
		if (at + len > n)
			break;
		if (class == 1 && type == TYPE_A && len == 4)
			find(&f, m + at, 4, 4);
		else if (class == 1 && type == TYPE_AAAA && len == 16)
			find(&f, m + at, 16, 16);
		else if (class == 1 &&
			 (type == TYPE_SVCB || type == TYPE_HTTPS))
			find_hints(&f, m + at, len);
		at += len;
	}
	return f.n;
}

static bool read_answer(const __u8 *m, size_t n, __u8 out, bool cached,
			struct answer *a)
{
	size_t end;

	memset(a, 0, sizeof(*a));
	end = question(m, n, a->name);
	if (!end)
		return false;
	a->n = addresses(m, n, a->ips);
	a->qtype = m[end - 4] << 8 | m[end - 3];
	a->rcode = m[3] & 0x0f;
	a->out = out;
	a->cached = cached;
	return true;
}

static int by_address(const void *a, const void *b)
{
	return memcmp(a, b, sizeof(struct ip));
}

/* Servers turn the addresses of an answer round. The monitor hears of them in
 * one order, so that of many it hears of the same few each time.
 */
static void tell_monitor(const struct ip *client,
			 const struct dns_query_src *query,
			 const struct answer *a)
{
	struct ip ips[MAX_ANSWERS];
	struct dns_note note = {
		.client = *client,
		.query = *query,
		.qtype = a->qtype,
		.out = a->out,
		.rcode = a->rcode,
		.nips = a->n < DNS_NOTE_IPS ? a->n : DNS_NOTE_IPS,
		.cached = a->cached,
	};

	memcpy(ips, a->ips, a->n * sizeof(ips[0]));
	qsort(ips, a->n, sizeof(ips[0]), by_address);
	memcpy(note.ips, ips, note.nips * sizeof(ips[0]));
	memcpy(note.name, a->name, sizeof(note.name));
	if (write(notes_fd, &note, sizeof(note)) == sizeof(note))
		return;
	if (errno == EAGAIN) {
		stats_count(STAT_ANSWER_LOST);
	} else {
		close(notes_fd);
		notes_fd = -1;
	}
}

/* `bpfroute route` asks for a name to say what would become of it for others. It
 * goes nowhere with the answer, so to it the addresses stand for nothing.
 */
static const char *own_proc(void)
{
	static char path[PATH_MAX];

	if (!path[0] && readlink("/proc/self/exe", path, sizeof(path) - 1) < 0)
		die("/proc/self/exe: %s", strerror(errno));
	return basename(path);
}

static bool asked_by_us(const struct dns_query_src *query)
{
	return !from_device(query) &&
	       !strncmp(query->program.proc, own_proc(), PROC_NAME - 1);
}

/* A name may hold any byte, and one that ends a line would begin another in the
 * journal.
 */
static const char *printable(char *s)
{
	char *c;

	for (c = s; *c; c++)
		if ((__u8)*c < ' ' || *c == 0x7f)
			*c = '?';
	return s;
}

static void tell_conflict(const struct dns_query_src *query, const char *asked,
			  char *other, const struct ip *ip)
{
	char name[DNS_NAME], proc[PROC_NAME], at[INET6_ADDRSTRLEN];
	const char *who = "an unknown program";

	stats_count(STAT_DOMAIN_CONFLICT);
	strscpy(name, asked, sizeof(name));
	strscpy(at, ip_str(ip), sizeof(at));
	if (from_device(query)) {
		who = device_str(query->noted.source);
	} else if (query->program.proc[0]) {
		strscpy(proc, query->program.proc, sizeof(proc));
		who = printable(proc);
	}
	pr_ratelimited(LOG_NOTICE,
		       "domain conflict: %s and %s share %s, queried by %s",
		       printable(name), printable(other), at, who);
}

/* Before who asked has the answer, its addresses stand for the name asked. The
 * monitor hears of every answer, the refusals too.
 */
static void record(const struct ip *client, const struct dns_query_src *query,
		   const struct answer *a)
{
	const struct ip *shared = NULL;
	char other[DNS_NAME];
	int i;

	for (i = 0; i < a->n && !asked_by_us(query); i++)
		if (global_unicast(&a->ips[i]) &&
		    records_put(query, &a->ips[i], a->name, other))
			shared = &a->ips[i];
	if (shared)
		tell_conflict(query, a->name, other, shared);
	if (notes_fd >= 0)
		tell_monitor(client, query, a);
}

static void record_message(const struct asker *to, __u8 out, size_t n,
			   bool cached)
{
	struct answer a;
	struct ip client;

	memcpy(&client, &to->client.sin6_addr, sizeof(client));
	if (read_answer(msg, n, out, cached, &a))
		record(&client, &to->query, &a);
}

static bool asked_by(const struct dns_query_key *key,
		     struct dns_query_src *query)
{
	if (key->number && noted_take(dns_query_src_fd, key, query))
		return true;
	stats_count(STAT_RELAY_UNKNOWN);
	return false;
}

static int not_connected(int fd)
{
	if (fd >= 0)
		close(fd);
	stats_count(STAT_RELAY_FAILED);
	return -1;
}

/* the resolver of an outbound that is asked next */
static const struct endpoint *resolver(__u8 out)
{
	const struct conf_out *o = &conf->outs[out];

	return &o->dns[resolver_at[out] % o->ndns];
}

/* A resolver on this host, such as systemd-resolved, has a cache of its own
 * and knows better when to empty it: the network may have changed.
 */
static bool caches_itself(const struct endpoint *e)
{
	const __be32 *a = e->ip.a;

	if (is_v4(&e->ip))
		return ntohl(a[3]) >> 24 == 127;
	return !a[0] && !a[1] && !a[2] && a[3] == htonl(1);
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

/* A socket to a resolver of an outbound that leaves through that outbound,
 * whatever the rules say about this program: to the first there is a way to.
 */
static int upstream(__u8 out, int type)
{
	unsigned int left = conf->outs[out].ndns;
	int fd = -1;

	while (left-- && (fd = connect_to(resolver(out), out, type)) < 0)
		resolver_at[out]++;
	return fd < 0 ? not_connected(fd) : fd;
}

static void answer(const struct asker *to, size_t n)
{
	char control[CMSG_SPACE(sizeof(struct in6_pktinfo))] = {};
	struct iovec iov = { msg, n };
	struct msghdr mh = { .msg_name = (void *)&to->client,
			     .msg_namelen = sizeof(to->client),
			     .msg_iov = &iov,
			     .msg_iovlen = 1,
			     .msg_control = control,
			     .msg_controllen = sizeof(control) };
	struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
	struct in6_pktinfo info = { .ipi6_addr = to->local.ipi6_addr };

	/* the same address may be on every link */
	if (IN6_IS_ADDR_LINKLOCAL(&info.ipi6_addr))
		info.ipi6_ifindex = to->local.ipi6_ifindex;
	cm->cmsg_level = IPPROTO_IPV6;
	cm->cmsg_type = IPV6_PKTINFO;
	cm->cmsg_len = CMSG_LEN(sizeof(info));
	memcpy(CMSG_DATA(cm), &info, sizeof(info));
	sendmsg(udp.fd, &mh, MSG_DONTWAIT);
}

static void drop_pending(struct pending *p)
{
	timer_stop(&unanswered, &p->timer);
	watch_close(&p->src);
	nlan_pending -= from_device(&p->asker.query);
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

/* RFC 5452 9.1: an answer has the ID and the question of the query. One that a
 * server cannot read may come back without its question.
 */
static bool answers_to(const struct pending *p, size_t n)
{
	char name[DNS_NAME];
	size_t end;

	if (n < 12 || memcmp(msg, p->asked, sizeof(p->asked)) ||
	    !(msg[2] & 0x80))
		return false;
	if (!msg[4] && !msg[5])
		return msg[3] & 0x0f;
	end = question(msg, n, name);
	return end && !strcmp(name, p->name) &&
	       !memcmp(msg + end - sizeof(p->type), p->type, sizeof(p->type));
}

static void on_reply(struct watch *src, uint32_t events)
{
	struct pending *p = container_of(src, struct pending, src);
	ssize_t n = recv(src->fd, msg, sizeof(msg), MSG_DONTWAIT);

	(void)events;
	if (n < 0 && errno != EAGAIN) {
		stats_count(STAT_RELAY_FAILED);
		drop_pending(p);
	}
	if (n < 0 || !answers_to(p, n))
		return;
	memcpy(msg, p->id, sizeof(p->id));
	record_message(&p->asker, p->out, n, false);
	if (p->key.len)
		cache_put(&p->key, msg, n, since_boot());
	answer(&p->asker, n);
	drop_pending(p);
}

/* A free place for this question; NULL if there are too many, of all or of it. */
static struct pending *place_for(__u8 out, const char *name, const __u8 *type,
				 bool lan)
{
	struct pending *p, *found = NULL;
	int same = 0;

	if (lan && nlan_pending == LAN_PENDING)
		return NULL;
	for (p = pendings; p < pendings + MAX_PENDING; p++) {
		if (p->src.fd < 0)
			found = p;
		else if (p->out == out && !strcmp(p->name, name) &&
			 !memcmp(p->type, type, sizeof(p->type)))
			same++;
	}
	return same < SAME_PENDING ? found : NULL;
}

/* Takes a query and what the kernel's side has noted of who sent it; 0 if there
 * is none, or it is not known who.
 */
static size_t receive(int fd, struct asker *from)
{
	char control[CMSG_SPACE(sizeof(struct in6_pktinfo)) +
		     CMSG_SPACE(sizeof(__u32))];
	struct iovec iov = { msg, sizeof(msg) };
	struct msghdr mh = { .msg_name = &from->client,
			     .msg_namelen = sizeof(from->client),
			     .msg_iov = &iov,
			     .msg_iovlen = 1,
			     .msg_control = control,
			     .msg_controllen = sizeof(control) };
	struct dns_query_key asked = { .proto = IPPROTO_UDP };
	ssize_t n = recvmsg(fd, &mh, MSG_DONTWAIT);
	struct cmsghdr *cm;

	if (n < 12 || mh.msg_namelen != sizeof(from->client) || msg[2] & 0x80)
		return 0;
	for (cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
		if (cm->cmsg_level == IPPROTO_IPV6 &&
		    cm->cmsg_type == IPV6_PKTINFO)
			memcpy(&from->local, CMSG_DATA(cm),
			       sizeof(from->local));
		else if (cm->cmsg_level == SOL_SOCKET &&
			 cm->cmsg_type == SO_PRIORITY)
			memcpy(&asked.number, CMSG_DATA(cm),
			       sizeof(asked.number));
	}
	return asked_by(&asked, &from->query) ? n : 0;
}

/* Asks the resolver the query of n bytes that p has the question of, with an ID
 * of this process's own.
 */
static bool forward(struct pending *p, size_t n)
{
	int fd = upstream(p->out, SOCK_DGRAM | SOCK_NONBLOCK);

	if (fd < 0)
		return false;
	memcpy(p->id, msg, sizeof(p->id));
	if (getrandom(p->asked, sizeof(p->asked), 0) != sizeof(p->asked))
		die("getrandom: %s", strerror(errno));
	memcpy(msg, p->asked, sizeof(p->asked));
	if (send(fd, msg, n, 0) != (ssize_t)n) {
		not_connected(fd);
		return false;
	}
	p->src = (struct watch){ .fd = fd, .ready = on_reply };
	return true;
}

static void on_query(struct watch *src, uint32_t events)
{
	struct asker from = {};
	struct cache_key key = {};
	char name[DNS_NAME];
	size_t n, end, kept;
	struct pending *p;
	bool lan;
	__u8 out;

	(void)events;
	n = receive(src->fd, &from);
	end = n ? question(msg, n, name) : 0;
	if (!end)
		return;
	out = decide(from.query.bits | domain_bits(conf, name));
	if (!answered_here(out)) {
		end = refuse(msg, end);
		record_message(&from, out, end, false);
		answer(&from, end);
		return;
	}
	if (conf->dns_cache && !caches_itself(resolver(out))) {
		forget_if_told();
		key.out = out;
		cache_key(&key, msg, n, end);
	}
	kept = key.len ? cache_get(&key, msg, since_boot(), msg) : 0;
	if (kept) {
		record_message(&from, out, kept, true);
		answer(&from, kept);
		return;
	}
	lan = from_device(&from.query);
	p = place_for(out, name, msg + end - sizeof(p->type), lan);
	if (!p) {
		stats_count(STAT_RELAY_BUSY);
		return;
	}
	p->out = out;
	memcpy(p->type, msg + end - sizeof(p->type), sizeof(p->type));
	if (!forward(p, n))
		return;
	p->asker = from;
	p->key = key;
	memcpy(p->name, name, sizeof(name));
	nlan_pending += lan;
	timer_set(&unanswered, &p->timer);
	if (!watch_set(&p->src, EPOLLIN))
		drop_pending(p);
}

/* A resolver that did not answer in time: the next query goes to the next. */
static void expire(struct timer *t)
{
	struct pending *p = container_of(t, struct pending, timer);

	resolver_at[p->out]++;
	stats_count(STAT_RELAY_TIMEOUT);
	drop_pending(p);
}

static bool read_all(int fd, __u8 *buf, size_t n)
{
	ssize_t got;

	for (; n; n -= got, buf += got) {
		got = read(fd, buf, n);
		if (got <= 0)
			return false;
	}
	return true;
}

static bool write_all(int fd, const __u8 *buf, size_t n)
{
	ssize_t put;

	for (; n; n -= put, buf += put) {
		put = write(fd, buf, n);
		if (put <= 0)
			return false;
	}
	return true;
}

/* one message with its length before it; 0 at the end of the stream */
static size_t read_message(int fd)
{
	size_t n;

	if (!read_all(fd, msg, 2))
		return 0;
	n = msg[0] << 8 | msg[1];
	return read_all(fd, msg + 2, n) ? n : 0;
}

static bool write_message(int fd, size_t n)
{
	msg[0] = n >> 8;
	msg[1] = n;
	return write_all(fd, msg, n + 2);
}

#if defined(__x86_64__)
#define NATIVE AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define NATIVE AUDIT_ARCH_AARCH64
#else
#error "no system call filter for this architecture"
#endif

/* to read, to write and to leave */
static const int calls[] = { SYS_read, SYS_write, SYS_exit_group,
			     SYS_clock_gettime };

static bool confine(void)
{
	size_t n = ARRAY_SIZE(calls), i;
	struct sock_filter f[ARRAY_SIZE(calls) + 6] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NATIVE, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
	};
	struct sock_fprog prog = { ARRAY_SIZE(f), f };

	for (i = 0; i < n; i++)
		f[4 + i] = (struct sock_filter)BPF_JUMP(
			BPF_JMP | BPF_JEQ | BPF_K, calls[i], n - i, 0);
	f[4 + n] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
						SECCOMP_RET_ERRNO | EPERM);
	f[5 + n] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
						SECCOMP_RET_ALLOW);
	return !prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

/* The parent has recorded the answer when it says so. */
static bool tell_parent(int parent, __u8 out, size_t n)
{
	struct answer a;
	char done;

	if (!read_answer(msg + 2, n, out, false, &a))
		return true;
	return write(parent, &a, sizeof(a)) == sizeof(a) &&
	       read(parent, &done, 1) == 1;
}

static void set_timeouts(int fd)
{
	struct timeval tv = { .tv_sec = DNS_TIMEOUT };

	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

/* The descriptors of a child that serves a connection. */
enum { CLIENT_FD = 3, PARENT_FD, SOCK_INFO_FD, NEXT_FD };

/* The child keeps the client's socket and the way to its parent; what the parent
 * had mapped and open is gone before it reads anything.
 */
static bool leave_parent(int client, int parent)
{
	struct __user_cap_header_struct hdr = { _LINUX_CAPABILITY_VERSION_3,
						0 };
	struct __user_cap_data_struct none[2] = {};
	sigset_t unblocked;

	sigemptyset(&unblocked);
	sigprocmask(SIG_SETMASK, &unblocked, NULL);
	alarm(TCP_DEADLINE);
	prctl(PR_SET_PDEATHSIG, SIGKILL);
	client = fcntl(client, F_DUPFD, 8);
	parent = fcntl(parent, F_DUPFD, 8);
	sock_info_fd = fcntl(sock_info_fd, F_DUPFD, 8);
	release();
	if (dup2(client, CLIENT_FD) < 0 || dup2(parent, PARENT_FD) < 0 ||
	    dup2(sock_info_fd, SOCK_INFO_FD) < 0 ||
	    syscall(SYS_close_range, NEXT_FD, ~0U, 0) ||
	    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
	    syscall(SYS_capset, &hdr, none))
		return false;
	sock_info_fd = SOCK_INFO_FD;
	set_timeouts(CLIENT_FD);
	return true;
}

/* The first query decides the outbound; once the resolver is connected the child
 * can only read and write. False if there is nobody to ask.
 */
static bool settle(__u8 out, int *up)
{
	if (out != OUT_REJECT) {
		*up = upstream(out, SOCK_STREAM);
		if (*up < 0)
			return false;
		set_timeouts(*up);
	}
	close(sock_info_fd);
	return confine();
}

/* What the resolver answers to the message of n bytes; 0 if it does not. */
static size_t ask_resolver(int up, size_t n)
{
	errno = 0;
	n = write_message(up, n) ? read_message(up) : 0;
	if (!n)
		stats_count(errno == EAGAIN ? STAT_RELAY_TIMEOUT :
					      STAT_RELAY_FAILED);
	return n;
}

/* The child that serves one TCP connection. */
static void serve(int client, int parent, const struct dns_query_src *query)
{
	char name[DNS_NAME];
	__u8 out, first;
	size_t n, end;
	int up = -1;

	if (!leave_parent(client, parent))
		_exit(1);

	for (first = OUT_LOCAL;; first = out) {
		n = read_message(CLIENT_FD);
		end = question(msg + 2, n, name);
		if (!end)
			break;
		out = decide(query->bits | domain_bits(conf, name));
		if (!answered_here(out))
			out = OUT_REJECT;
		if (first == OUT_LOCAL ? !settle(out, &up) : out != first)
			break;
		n = out == OUT_REJECT ? refuse(msg + 2, end) :
					ask_resolver(up, n);
		if (!n || !tell_parent(PARENT_FD, out, n) ||
		    !write_message(CLIENT_FD, n))
			break;
	}
	_exit(0);
}

static void on_told(struct watch *src, uint32_t events)
{
	struct worker *w = container_of(src, struct worker, src);
	struct answer a;
	ssize_t n = read(src->fd, &a, sizeof(a));

	(void)events;
	if (n < 0 && errno == EAGAIN)
		return;
	if (n != sizeof(a) || a.n < 0 || a.n > MAX_ANSWERS) {
		watch_close(&w->src);
		return;
	}
	a.name[sizeof(a.name) - 1] = '\0';
	record(&w->client, &w->query, &a);
	if (write(src->fd, "", 1) != 1)
		watch_close(&w->src);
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

static void on_worker_exited(struct child *c, int status)
{
	struct worker *w = container_of(c, struct worker, child);
	char text[CHILD_STATUS];

	if (WIFSIGNALED(status)) {
		stats_count(WTERMSIG(status) == SIGALRM ? STAT_RELAY_TIMEOUT :
							  STAT_RELAY_FAILED);
		pr_ratelimited(LOG_WARNING, "TCP worker %s",
			       child_status_str(status, text));
	}
	watch_close(&w->src);
}

static void on_connection(struct watch *src, uint32_t events)
{
	int client = accept4(src->fd, NULL, NULL, SOCK_CLOEXEC);
	int i, pair[2], lan_workers = 0;
	struct worker *w = NULL;
	struct dns_query_key key;
	struct dns_query_src query;
	pid_t pid;

	(void)events;
	if (client < 0)
		return;
	for (i = 0; i < MAX_WORKERS; i++) {
		if (!workers[i].child.pid)
			w = &workers[i];
		else
			lan_workers += from_device(&workers[i].query);
	}
	if (!connected_by(client, &key) || !asked_by(&key, &query))
		goto out;
	if (!w || (from_device(&query) && lan_workers >= LAN_WORKERS)) {
		stats_count(STAT_RELAY_BUSY);
		goto out;
	}
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) {
		not_connected(-1);
		goto out;
	}
	w->client = key.from;
	w->query = query;
	w->child.exited = on_worker_exited;
	pid = child_fork(&w->child);
	if (!pid)
		serve(client, pair[1], &query);
	close(pair[1]);
	if (pid < 0) {
		pr_ratelimited(LOG_WARNING, "failed to fork TCP worker: %s",
			       strerror(errno));
		not_connected(pair[0]);
		goto out;
	}
	w->src = (struct watch){ .fd = pair[0], .ready = on_told };
	fcntl(pair[0], F_SETFL, O_NONBLOCK);
	if (!watch_set(&w->src, EPOLLIN))
		watch_close(&w->src);
out:
	close(client);
}

void dns_in_child(void (*fn)(void))
{
	release = fn;
}

/* where the monitor hears of each answer; a negative number is nowhere */
void dns_notes(int fd)
{
	if (notes_fd >= 0)
		close(notes_fd);
	notes_fd = fd;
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
__u16 dns_start(__u16 before, int sock_info, int dns_query_src, int flushes)
{
	int tries, i;
	__u16 port;

	own_proc();
	sock_info_fd = sock_info;
	dns_query_src_fd = dns_query_src;
	flushes_fd = flushes;
	if (conf->dns_cache) {
		cache_init(conf->dns_cache);
		bpf_map_lookup_elem(flushes_fd, &(__u32){ 0 }, &flushes_seen);
	}
	for (i = 0; i < MAX_PENDING; i++)
		pendings[i].src.fd = -1;
	for (i = 0; i < MAX_WORKERS; i++)
		workers[i].src.fd = -1;
	for (tries = 0; tries < 16; tries++) {
		open_sockets();
		if (before && !tries)
			dns_share_port();
		port = listen_on(tries ? 0 : before);
		if (port) {
			timers_add(&unanswered);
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
