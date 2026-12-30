// SPDX-License-Identifier: GPL-2.0-or-later
/* Queries are redirected to lo and delivered to the relay by sk_lookup, so the
 * original destination is preserved. The programs have recorded the client by
 * addresses, ports and ID. See relay.h.
 */
#define pr_fmt(...) "dns: " __VA_ARGS__
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <linux/capability.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <sys/socket.h>
#include <bpf/bpf.h>
#include "address.h"
#include "conf.h"
#include "entry.h"
#include "map.h"
#include "message.h"
#include "relay.h"
#include "stats.h"
#include "bpf/android.h"
#include "bpf/stats.h"
#include "lib/log.h"

static int choices_fd;
static int queries_fd;

void relay_init(int sockets, int queries)
{
	choices_fd = sockets;
	queries_fd = queries;
}

int relay_needs(int fd)
{
	if (fd >= 0)
		choices_fd = fd;
	return choices_fd;
}

/* required by SO_MARK */
__u32 relay_caps(void)
{
	return 1u << CAP_NET_RAW;
}

static bool set(int fd, int level, int option)
{
	int on = 1;

	return !setsockopt(fd, level, option, &on, sizeof(on));
}

/* Transparent sockets receive the original destination, including the interface
 * for link-local addresses, which is stored in asker->local. IPV6_TRANSPARENT
 * also applies to IPv4, but the original destination needs a separate option.
 */
bool relay_options(int udp, int tcp)
{
	return set(udp, IPPROTO_IPV6, IPV6_TRANSPARENT) &&
	       set(tcp, IPPROTO_IPV6, IPV6_TRANSPARENT) &&
	       set(udp, IPPROTO_IPV6, IPV6_RECVORIGDSTADDR) &&
	       set(udp, IPPROTO_IP, IP_RECVORIGDSTADDR);
}

void relay_listening(int udp, int tcp)
{
	__u32 datagrams = SOCKET_OF(OUT_RELAY, 1),
	      stream = SOCKET_OF(OUT_RELAY, 0);
	__u64 fd = udp;

	map_set(skel->maps.proxy_socks, &datagrams, &fd);
	fd = tcp;
	map_set(skel->maps.proxy_socks, &stream, &fd);
}

static bool asked_by(struct dns_query_key *key, struct asker *asker)
{
	struct query q;

	memcpy(&key->from, &asker->client.sin6_addr, sizeof(key->from));
	key->to = asker->to.ip;
	key->port = asker->client.sin6_port;
	if (asker->to.port && noted_take(queries_fd, key, &q)) {
		asker->query = q.src;
		asker->mark = q.mark;
		return true;
	}
	stats_count(STAT_RELAY_UNKNOWN);
	return false;
}

/* If a query is sent again with the same ID, there is one entry for both. The
 * client uses the first response.
 */
size_t relay_receive(int fd, struct asker *asker, __u8 *msg, size_t size)
{
	char control[CMSG_SPACE(sizeof(struct sockaddr_in6)) +
		     CMSG_SPACE(sizeof(struct sockaddr_in))];
	struct dns_query_key key = { .proto = IPPROTO_UDP };
	struct iovec iov = { msg, size };
	struct msghdr mh = { .msg_name = &asker->client,
			     .msg_namelen = sizeof(asker->client),
			     .msg_iov = &iov,
			     .msg_iovlen = 1,
			     .msg_control = control,
			     .msg_controllen = sizeof(control) };
	struct sockaddr_in6 to6;
	struct sockaddr_in to4;
	struct cmsghdr *cm;
	__be16 id;
	ssize_t n;

	*asker = (struct asker){};
	n = recvmsg(fd, &mh, MSG_DONTWAIT);
	if (n < MESSAGE_HEAD || mh.msg_namelen != sizeof(asker->client) ||
	    msg[2] & 0x80)
		return 0;
	for (cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
		if (cm->cmsg_level == IPPROTO_IP &&
		    cm->cmsg_type == IP_ORIGDSTADDR) {
			memcpy(&to4, CMSG_DATA(cm), sizeof(to4));
			asker->to.ip = (struct ip){
				.a = { 0, 0, MAPPED, to4.sin_addr.s_addr }
			};
			asker->to.port = to4.sin_port;
		} else if (cm->cmsg_level == IPPROTO_IPV6 &&
			   cm->cmsg_type == IPV6_ORIGDSTADDR) {
			memcpy(&to6, CMSG_DATA(cm), sizeof(to6));
			memcpy(&asker->to.ip, &to6.sin6_addr,
			       sizeof(asker->to.ip));
			asker->to.port = to6.sin6_port;
			asker->local.sin6_scope_id = to6.sin6_scope_id;
		}
	}
	memcpy(&id, msg, sizeof(id));
	key.number = id;
	return asked_by(&key, asker) ? n : 0;
}

bool relay_accepted(int fd, struct asker *asker)
{
	struct dns_query_key key = { .proto = IPPROTO_TCP };
	struct sockaddr_in6 *peer = &asker->client, local;
	socklen_t len = sizeof(*peer), local_len = sizeof(local);

	*asker = (struct asker){};
	if (getpeername(fd, (struct sockaddr *)peer, &len) ||
	    getsockname(fd, (struct sockaddr *)&local, &local_len))
		return false;
	memcpy(&asker->to.ip, &local.sin6_addr, sizeof(asker->to.ip));
	asker->to.port = local.sin6_port;
	asker->local.sin6_scope_id = local.sin6_scope_id;
	return asked_by(&key, asker);
}

/* Set all TTLs to 0, so that netd does not cache the response for all apps:
 * queries of other apps would not be seen here. netd uses the lowest TTL of the
 * response, or that of the SOA record if there is no answer, see
 * resolv_cache_add() in res_cache.cpp. The cache of the relay keeps the
 * original TTL. OPT records use the field for other data, RFC 6891 6.1.3.
 */
void relay_prepare(__u8 *m, size_t n)
{
	unsigned int questions, records;
	size_t at = MESSAGE_HEAD;

	if (n < at)
		return;
	questions = m[4] << 8 | m[5];
	records =
		(m[6] << 8 | m[7]) + (m[8] << 8 | m[9]) + (m[10] << 8 | m[11]);
	while (questions--)
		at = message_skip_name(m, n, at) + 4;
	while (records--) {
		at = message_skip_name(m, n, at);
		if (at + 10 > n)
			return;
		if (m[at] || m[at + 1] != 41)
			memset(m + at + 4, 0, 4);
		at += 10 + (m[at + 8] << 8 | m[at + 9]);
	}
}

/* The source address is the original destination, which is not a local address.
 */
void relay_answer(int fd, const struct asker *asker, __u8 *msg, size_t n)
{
	struct sockaddr_in6 from = { .sin6_family = AF_INET6,
				     .sin6_port = asker->to.port,
				     .sin6_scope_id =
					     asker->local.sin6_scope_id };
	int s = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	(void)fd;
	memcpy(&from.sin6_addr, &asker->to.ip, sizeof(from.sin6_addr));
	relay_prepare(msg, n);
	if (s < 0 || !set(s, SOL_SOCKET, SO_REUSEADDR) ||
	    !set(s, IPPROTO_IPV6, IPV6_TRANSPARENT) ||
	    bind(s, (struct sockaddr *)&from, sizeof(from)) ||
	    sendto(s, msg, n, MSG_DONTWAIT, (struct sockaddr *)&asker->client,
		   sizeof(asker->client)) < 0)
		pr_ratelimited(LOG_WARNING, "failed to send response: %s",
			       strerror(errno));
	if (s >= 0)
		close(s);
}

/* The mark of the client selects the network of the resolver. */
bool relay_bind(int fd, __u8 out, const struct asker *asker)
{
	struct choice c = { .way = CHOICE_LEAVES, .forced = out + 1 };

	return !(conf->outs[out].original &&
		 setsockopt(fd, SOL_SOCKET, SO_MARK, &asker->mark,
			    sizeof(asker->mark))) &&
	       !bpf_map_update_elem(choices_fd, &fd, &c, BPF_ANY);
}
