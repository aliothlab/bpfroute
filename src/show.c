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
#include "lru.h"
#include "stats.h"

int pinned(const char *name)
{
	char path[64];
	int fd;

	snprintf(path, sizeof(path), PIN_DIR "/%s", name);
	fd = bpf_obj_get(path);
	if (fd < 0)
		die("%s: %s", path, strerror(errno));
	return fd;
}

static void forget_map(int fd)
{
	struct domain_key key, next;
	bool more;

	more = !bpf_map_get_next_key(fd, NULL, &key);
	while (more) {
		more = !bpf_map_get_next_key(fd, &key, &next);
		bpf_map_delete_elem(fd, &key);
		key = next;
	}
}

void forget_domains(int host, int lan)
{
	forget_map(host);
	forget_map(lan);
}

static __u32 map_id(int fd)
{
	struct bpf_map_info info = {};
	__u32 len = sizeof(info);

	if (bpf_obj_get_info_by_fd(fd, &info, &len))
		die("map host_domains: %s", strerror(errno));
	return info.id;
}

/* The addresses recorded for names, and what the relay keeps of answers. A
 * configuration that is on its way looks at the count once its records can be
 * found here.
 */
void show_forget(void)
{
	int fd = pinned("config/host_domains"), count = pinned("forgets"),
	    after;
	__u32 zero = 0, n;

	forget_domains(fd, pinned("config/lan_domains"));
	if (bpf_map_lookup_elem(count, &zero, &n))
		die("map forgets: %s", strerror(errno));
	n++;
	if (bpf_map_update_elem(count, &zero, &n, BPF_ANY))
		die("map forgets: %s", strerror(errno));
	after = pinned("config/host_domains");
	if (map_id(after) != map_id(fd))
		forget_domains(after, pinned("config/lan_domains"));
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
	int fd = pinned("stats"), relay_fd = pinned("relay_stats");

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
		outbounds = pinned("config/outbounds");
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
	int fd = pinned(map);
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
		    lru_lookup(fd, &key, &f) && f.kind == FLOW_DECIDED &&
		    is_current(f.out, f.gen) && f.over != FLOW_OVER &&
		    (!key.ifindex || if_indextoname(key.ifindex, dev)))
			idle = (int)((__u32)ts.tv_sec - f.seen) + 1;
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
	int fd = pinned("clients");
	struct redirect c;
	bool more;

	if (diag < 0)
		die("sock_diag: %s", strerror(errno));
	more = !bpf_map_get_next_key(fd, NULL, &key);
	while (more) {
		more = !bpf_map_get_next_key(fd, &key, &next);
		if (lru_lookup(fd, &key, &c) && c.out < OUT_MAX &&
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

/* The outbound of a connection to the address from a process here
 * that no condition names, and the flows to it that are known now.
 */
static void route_address(const struct ip *dst)
{
	static int prog = -1, names;
	int key;
	__u64 args[3] = { dst->a[0] | (__u64)dst->a[1] << 32,
			  dst->a[2] | (__u64)dst->a[3] << 32, 0 };
	LIBBPF_OPTS(bpf_test_run_opts, run, .ctx_in = args,
		    .ctx_size_in = sizeof(args));

	if (prog < 0) {
		prog = pinned("config/route");
		names = pinned("config/names");
		key = pinned("nh_key");
		if (bpf_map_lookup_elem(key, &(__u32){ 0 }, &lru_key))
			die("map nh_key: %s", strerror(errno));
		close(key);
	}
	if (bpf_prog_test_run_opts(prog, &run))
		die("route: %s", strerror(errno));
	printf("  %-39s  %s%s\n", ip_str(dst), out_name(names, run.retval),
	       (__u8)run.retval == OUT_LOCAL ? "" :
	       run.retval & ROUTE_RECORDED   ? "  (recorded for a domain)" :
					       "");
	show_clients(names, dst);
	show_flows("host_flows", names, dst);
	show_flows("guest_flows", names, dst);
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
	for (i = 0; (bits & conf.routes[i].need) != conf.routes[i].need; i++)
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
