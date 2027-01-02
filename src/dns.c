// SPDX-License-Identifier: GPL-2.0-or-later
/* Sockets and process of the DNS relay. The daemon keeps the sockets, so that
 * queries are not lost when the process is restarted.
 */
#define pr_fmt(...) "dns: " __VA_ARGS__
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "address.h"
#include "child.h"
#include "dns.h"
#include "map.h"
#include "pin.h"
#include "rawip.h"
#include "relay.h"
#include "stats.h"
#include "lib/compiler.h"
#include "lib/log.h"

static bool start_relay(struct supervised *s);
static void relay_ended(struct supervised *s);

static struct relay_fds fds;
static void (*release)(void);
/* closed when the daemon ends */
static int held = -1;
static struct supervised relay = { .name = "dns",
				   .start = start_relay,
				   .ended = relay_ended,
				   .again = 1,
				   .early = 5 };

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

	if (bpf_map_update_elem(fds.sock_info, &fd, &info, BPF_ANY))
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

	if (bpf_map_update_elem(bpf_map__fd(skel->maps.proxy_socks), &place,
				&value, BPF_ANY))
		die("map proxy_socks: %s", strerror(errno));
}

static void open_sockets(void)
{
	rawip_open(&fds.answers);
	mark_socket(fds.answers.v4, true);
	if (fds.answers.v6 >= 0)
		mark_socket(fds.answers.v6, true);
	fds.udp = open_socket(SOCK_DGRAM);
	fds.tcp = open_socket(SOCK_STREAM);
	if (!set_option(fds.udp, IPPROTO_IP, IP_RECVORIGDSTADDR, 1) ||
	    !set_option(fds.udp, IPPROTO_IPV6, IPV6_RECVORIGDSTADDR, 1) ||
	    !set_option(fds.udp, SOL_SOCKET, SO_RCVPRIORITY, 1) ||
	    listen(fds.tcp, 64))
		die("relay: %s", strerror(errno));
	register_socket(fds.udp, true);
	register_socket(fds.tcp, false);
}

static void open_maps(void)
{
	fds.sock_info = bpf_map__fd(skel->maps.sock_info);
	fds.dns_query_src = bpf_map__fd(skel->maps.dns_query_src);
	fds.records = (struct record_maps){
		.domains = bpf_map__fd(skel->maps.domains),
		.records = bpf_map__fd(skel->maps.records),
		.strings = bpf_map__fd(skel->maps.strings),
		.programs = bpf_map__fd(skel->maps.programs),
		.numbered = bpf_map__fd(skel->maps.numbered),
		.flushes = pin_open_readonly("flushes"),
	};
	fds.outbounds = pin_open_readonly("config/outbounds");
	fds.proxy_socks = pin_open_readonly("config/proxy_socks");
	fds.exits = pin_open_readonly("config/exits");
	stats_map(bpf_map__fd(skel->maps.relay_stats));
}

static void __noreturn run_relay(int parent)
{
	int *const kept[] = {
		&fds.udp,
		&fds.tcp,
		&fds.answers.v4,
		&fds.answers.v6,
		&fds.parent,
		&fds.notes,
		&fds.sock_info,
		&fds.dns_query_src,
		&fds.records.domains,
		&fds.records.records,
		&fds.records.strings,
		&fds.records.programs,
		&fds.records.numbered,
		&fds.records.flushes,
		&fds.outbounds,
		&fds.proxy_socks,
		&fds.exits,
	};

	fds.parent = parent;
	child_detach("bpfroute-dns", kept, ARRAY_SIZE(kept), release);
	relay_run(&fds);
}

/* Waits until the relay has loaded its records, because the programs need them
 * when they are attached.
 */
static bool start_relay(struct supervised *s)
{
	int pair[2];
	pid_t pid;
	char ready;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
		return false;
	pid = child_fork(&s->child);
	if (!pid)
		run_relay(pair[1]);
	close(pair[1]);
	held = pair[0];
	if (pid < 0) {
		relay_ended(s);
		return false;
	}
	if (read(held, &ready, 1) != 1 && starting)
		die("relay failed to start");
	return true;
}

static void relay_ended(struct supervised *s)
{
	(void)s;
	close(held);
	held = -1;
}

void dns_start(int notes, void (*fn)(void))
{
	release = fn;
	fds.notes = notes;
	open_maps();
	open_sockets();
	supervise(&relay);
}
