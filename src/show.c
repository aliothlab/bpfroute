// SPDX-License-Identifier: GPL-2.0-only
/* The commands that ask what the kernel holds, beside the running daemon. */
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <bpf/bpf.h>
#include "daemon.h"
#include "entry.h"
#include "publish.h"
#include "records.h"
#include "stats.h"

int pin_open(const char *name)
{
	char path[64];
	int fd;

	snprintf(path, sizeof(path), PIN_DIR "/%s", name);
	fd = bpf_obj_get(path);
	if (fd < 0)
		die("%s: %s", path, strerror(errno));
	return fd;
}

/* From here on nothing counts that was recorded or that the relay kept. */
void show_flush(void)
{
	int fd = pin_open("flushes");
	__u32 zero = 0, n;

	if (bpf_map_lookup_elem(fd, &zero, &n) ||
	    bpf_map_update_elem(fd, &zero, &(__u32){ n + 1 }, BPF_ANY))
		die("map flushes: %s", strerror(errno));
}

/* what each counts, in full, is in doc/stat.md */
static const struct {
	const char *name, *what;
} stats[STAT_MAX] = {
	[STAT_INSERT_FAILED] = { "insert_failed",
				 "entries a full table did not take" },
	[STAT_ENTRY_REUSED] = { "entry_reused",
				"entries replaced while they were read" },
	[STAT_NO_STORAGE] = { "no_storage",
			      "sockets left without storage of their own" },
	[STAT_NO_FLOW] = { "no_flow", "packets of a connection not known" },
	[STAT_RP_FILTER] = { "rp_filter",
			     "packets from an address not routed that way" },
	[STAT_MALFORMED] = { "malformed", "packets that cannot be parsed" },
	[STAT_FRAG_NO_FIRST] = { "frag_no_first",
				 "fragments without their first" },
	[STAT_NO_PROXY] = { "no_proxy",
			    "connections and datagrams without a proxy" },
	[STAT_NO_RULE] = { "no_rule",
			   "datagrams the routing rule did not bring back" },
	[STAT_QUERY_DROPPED] = { "query_dropped",
				 "DNS queries that could not be redirected" },
	[STAT_BIND_LOST] = { "bind_lost",
			     "new listeners the daemon was not told of" },
	[STAT_EVENT_LOST] = { "event_lost",
			      "connection events the monitor did not get" },
	[STAT_ANSWER_LOST] = { "answer_lost",
			       "DNS answers the monitor did not get" },
	[STAT_RELAY_UNKNOWN] = { "relay_unknown",
				 "DNS queries from a client not known" },
	[STAT_RELAY_BUSY] = { "relay_busy",
			      "DNS queries over the limit of pending ones" },
	[STAT_RELAY_FAILED] = { "relay_failed",
				"DNS queries that did not reach a resolver" },
	[STAT_RELAY_TIMEOUT] = { "relay_timeout",
				 "DNS queries no resolver answered in time" },
	[STAT_DOMAIN_CONFLICT] = { "domain_conflict",
				   "answers with an address of another domain" },
};

void show_stat(void)
{
	int fd = pin_open("stats"), relay_fd = pin_open("relay_stats");

	for (__u32 i = 0; i < STAT_MAX; i++)
		printf("%-15s %10llu  %s\n", stats[i].name,
		       stats_read(fd, relay_fd, i), stats[i].what);
}

static bool is_current(__u8 out, __u32 gen)
{
	static int outbounds = -1;
	struct outbound o = {};
	__u32 i = out;

	if (out >= OUT_MAX)
		return true;
	if (outbounds < 0)
		outbounds = pin_open("config/outbounds");
	return !bpf_map_lookup_elem(outbounds, &i, &o) && o.gen == gen;
}

static const char *out_name(int names, __u8 out)
{
	static char name[OUT_NAME + 1];
	__u32 i = out;

	if (out == OUT_REJECT)
		return "reject";
	if (out == OUT_LOCAL)
		return "local";
	if (bpf_map_lookup_elem(names, &i, name) || !*name)
		return "?";
	return name;
}

static void show_flows(const char *map, int names, const struct ip *dst)
{
	struct flow_key key, next;
	char dev[IF_NAMESIZE];
	int fd = pin_open(map);
	struct timespec ts;
	struct flow f;
	bool more;
	int idle;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	more = !bpf_map_get_next_key(fd, NULL, &key);
	while (more) {
		more = !bpf_map_get_next_key(fd, &key, &next);
		idle = 0;
		if (!memcmp(&key.daddr, dst, sizeof(*dst)) &&
		    entry_read(fd, &key, &f) && f.kind == FLOW_DECIDED &&
		    is_current(f.out, f.gen) &&
		    FLOW_DONE(f.state) != FLOW_OVER &&
		    (!key.ifindex || if_indextoname(key.ifindex, dev)))
			idle = (int)((__u32)ts.tv_sec - FLOW_SEEN(f.state)) + 1;
		if (idle && (key.proto != IPPROTO_UDP || idle <= UDP_IDLE))
			printf("      %s  %s %u -> %u  %s  %s  idle %d s\n",
			       key.proto == IPPROTO_TCP ? "tcp" : "udp",
			       ip_str(&key.saddr), ntohs(key.sport),
			       ntohs(key.dport), key.ifindex ? dev : "host",
			       out_name(names, f.out), idle - 1);
		key = next;
	}
	close(fd);
}

/* Whether the connection from this address and port to a proxy on the
 * loopback address is still there. One that both ends have closed lingers
 * for a minute, and the kernel still finds it.
 */
static bool connected(int diag, const struct redirect_key *key)
{
	struct {
		struct nlmsghdr nh;
		struct inet_diag_req_v2 req;
	} msg = {
		.nh = { .nlmsg_len = sizeof(msg),
			.nlmsg_type = SOCK_DIAG_BY_FAMILY,
			.nlmsg_flags = NLM_F_REQUEST },
		.req = { .sdiag_family = AF_INET6,
			 .sdiag_protocol = IPPROTO_TCP,
			 .idiag_states = ~0U,
			 .id = { .idiag_sport = key->port,
				 .idiag_dport = htons(key->proxy_port),
				 .idiag_cookie = { INET_DIAG_NOCOOKIE,
						   INET_DIAG_NOCOOKIE } } },
	};
	struct {
		struct nlmsghdr nh;
		struct inet_diag_msg msg;
		char rest[512];
	} answer;

	if (is_v4(&key->ip)) {
		msg.req.sdiag_family = AF_INET;
		msg.req.id.idiag_src[0] = key->ip.a[3];
		msg.req.id.idiag_dst[0] = htonl(INADDR_LOOPBACK);
	} else {
		memcpy(msg.req.id.idiag_src, key->ip.a, sizeof(key->ip.a));
		msg.req.id.idiag_dst[3] = htonl(1);
	}
	if (send(diag, &msg, sizeof(msg), 0) < 0 ||
	    recv(diag, &answer, sizeof(answer), 0) < (ssize_t)sizeof(answer.nh))
		die("sock_diag: %s", strerror(errno));
	return answer.nh.nlmsg_type == SOCK_DIAG_BY_FAMILY &&
	       answer.nh.nlmsg_len >= NLMSG_LENGTH(sizeof(answer.msg)) &&
	       answer.msg.idiag_timer != IDIAG_TIMER_TIMEWAIT;
}

static void show_clients(int names, const struct ip *dst)
{
	int diag = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC,
			  NETLINK_SOCK_DIAG);
	struct redirect_key key, next;
	int fd = pin_open("tcp_redirects");
	struct redirect c;
	bool more;

	if (diag < 0)
		die("sock_diag: %s", strerror(errno));
	more = !bpf_map_get_next_key(fd, NULL, &key);
	while (more) {
		more = !bpf_map_get_next_key(fd, &key, &next);
		if (entry_read(fd, &key, &c) && c.out < OUT_MAX &&
		    is_current(c.out, c.gen) &&
		    !memcmp(&c.to.ip, dst, sizeof(*dst)) &&
		    connected(diag, &key))
			printf("      tcp  %s %u -> %u  host  %s\n",
			       ip_str(&key.ip), ntohs(key.port),
			       ntohs(c.to.port), out_name(names, c.out));
		key = next;
	}
	close(diag);
	close(fd);
}

static void show_name(const struct asked_name *a, bool must)
{
	const __u8 *mac = (const __u8 *)&a->who;

	printf("      %s  asked by ", a->name);
	if (a->kind == ASKED_BY_LAN)
		printf("%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2],
		       mac[3], mac[4], mac[5]);
	else
		printf("%s", a->program.proc);
	printf("%s\n", must ? "  (must)" : "");
}

/* The names that the address stands for, to a program or a LAN host: those with
 * must, and the last one if it is not one of them.
 */
static void show_names(__u32 kind, const struct ip *dst)
{
	int domains = pin_open("config/domains");
	int names = pin_open("domain_names");
	int count = pin_open("flushes");
	struct domain_key key, next;
	struct known_domain known;
	__u32 zero = 0, flushed, at;
	struct asked_name a;
	bool more, shown;

	if (bpf_map_lookup_elem(count, &zero, &flushed))
		die("map flushes: %s", strerror(errno));
	close(count);
	more = !bpf_map_get_next_key(domains, NULL, &key);
	for (; more; key = next) {
		more = !bpf_map_get_next_key(domains, &key, &next);
		if (key.kind != kind || memcmp(&key.ip, dst, sizeof(*dst)) ||
		    !published(domains, &key, &known) ||
		    known.flushed != flushed)
			continue;
		shown = false;
		for (at = known.must;
		     at && record_name(names, &key, at - 1, &a); at = a.next) {
			show_name(&a, true);
			shown |= at - 1 == known.last;
		}
		if (!shown && record_name(names, &key, known.last, &a))
			show_name(&a, false);
	}
	close(domains);
	close(names);
}

/* The outbound of a connection to the address from this process, as if no
 * condition named it, and what is known of the address now.
 */
static void route_address(const struct ip *dst)
{
	static int prog = -1, names;
	struct endpoint to = { .ip = *dst };
	LIBBPF_OPTS(bpf_test_run_opts, run, .data_in = &to,
		    .data_size_in = sizeof(to));

	if (prog < 0) {
		prog = pin_open("config/route");
		names = pin_open("config/outbound_names");
	}
	if (bpf_prog_test_run_opts(prog, &run))
		die("route: %s", strerror(errno));
	printf("  %-39s  %s%s\n", ip_str(dst), out_name(names, run.retval),
	       (__u8)run.retval == OUT_LOCAL ? "" :
	       run.retval & ROUTE_RECORDED   ? "  (recorded for a domain)" :
					       "");
	show_names(ASKED_BY_PROGRAM, dst);
	show_names(ASKED_BY_LAN, dst);
	show_clients(names, dst);
	show_flows("host_flows", names, dst);
	show_flows("lan_flows", names, dst);
}

/* Who answers a query for the name from a process that no condition names,
 * by the configuration file, and the addresses the name has now.
 */
static void route_name(const char *name)
{
	struct addrinfo hints = { .ai_socktype = SOCK_STREAM }, *found, *ai;
	const struct conf_out *o;
	struct ip ip, seen[16];
	int i, nseen = 0;
	__u64 bits;

	if (!conf.nouts)
		conf_read(CONF_PATH, &conf);
	bits = conf_domain_bits(&conf, name);
	for (i = 0; (bits & conf.routes[i].match) != conf.routes[i].match; i++)
		;
	printf("  dns  ");
	if (conf.routes[i].out >= conf.nouts) {
		printf("refused  [reject]\n");
		return;
	}
	o = &conf.outs[conf.routes[i].out];
	for (i = 0; i < o->ndns; i++)
		printf("%s ", ip_str(&o->dns[i].ip));
	printf("%s [%s]\n", o->ndns ? "" : "refused ", o->name);
	if (!o->ndns || getaddrinfo(name, NULL, &hints, &found))
		return;
	for (ai = found; ai; ai = ai->ai_next) {
		if (ai->ai_family == AF_INET) {
			ip = (struct ip){ .a[2] = MAPPED };
			ip.a[3] = ((struct sockaddr_in *)ai->ai_addr)
					  ->sin_addr.s_addr;
		} else if (ai->ai_family == AF_INET6) {
			memcpy(&ip,
			       &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr,
			       sizeof(ip));
		} else {
			continue;
		}
		for (i = 0; i < nseen && memcmp(&seen[i], &ip, sizeof(ip)); i++)
			;
		if (i < nseen || nseen == 16)
			continue;
		seen[nseen++] = ip;
		route_address(&ip);
	}
	freeaddrinfo(found);
}

/* an address, a name, or a URL that holds one */
void show_route(char *arg)
{
	char *host = strstr(arg, "://"), *end, *c;
	struct ip ip;

	host = host ? host + 3 : arg;
	end = host + strcspn(host, "/?#");
	*end = '\0';
	c = strrchr(host, '@');
	host = c ? c + 1 : host;
	if (*host == '[') {
		host++;
		host[strcspn(host, "]")] = '\0';
	} else if (strchr(host, ':') == strrchr(host, ':')) {
		host[strcspn(host, ":")] = '\0';
	}
	puts(host);
	if (conf_parse_ip(host, &ip)) {
		route_address(&ip);
		return;
	}
	for (c = host; *c; c++) {
		if (*c >= 'A' && *c <= 'Z')
			*c += 'a' - 'A';
		if (!strchr("abcdefghijklmnopqrstuvwxyz0123456789-_.", *c))
			die("%s: neither an address nor a name", host);
	}
	if (!*host || c[-1] == '.')
		die("%s: neither an address nor a name", arg);
	route_name(host);
}
