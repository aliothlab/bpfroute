// SPDX-License-Identifier: GPL-2.0-or-later
/* prog: load all programs through the verifier, then run the packet programs
 * with BPF_PROG_TEST_RUN. The output is KTAP, the names in brackets refer to
 * doc/test-plan.md.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <linux/bpf.h>
#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include "../../src/bpf/config.h"
#include "../../src/bpf/event.h"
#include "../../src/bpf/stats.h"
#include "../../src/lib/compiler.h"
#include "../../src/lib/log.h"
#include "../../src/lib/strscpy.h"
#include "../../src/entry.h"
#include "../../src/publish.h"
#include "../../src/bpfroute.skel.h"
#include "../../src/not_ready.skel.h"
#include "../../src/stats.h"
#include "../../src/table.h"
#include "race.h"
#include "race.skel.h"
#include <stdatomic.h>

#define TH_FIN 0x01
#define TH_SYN 0x02
#define TH_RST 0x04
#define TH_PUSH 0x08
#define TH_ACK 0x10
#define MARK_TPROXY 1
#define MARK_DIRECT 2
#define MARK_HIJACK 4
#define MARK_EXIT 8
#define RELAY 5300
#define CGROUP "/sys/fs/cgroup"
#define REDIRECT TCX_REDIRECT

/* conditions of the rules below, one bit each */
enum {
	B_TCP = 1 << 0,
	B_UDP = 1 << 1,
	B_CN = 1 << 2,
	B_DOT = 1 << 3,
	B_MAC2 = 1 << 4,
	B_LAN = 1 << 5,
	B_DOMAIN = 1 << 6,
	B_DNS = 1 << 7,
	B_SRC = 1 << 8,
	B_STUN_PORT = 1 << 9,
	B_STUN = 1 << 10,
};

enum { MAIN, HK, DIRECT };

static struct bpfroute_bpf *skel;
static struct not_ready_bpf *not_ready;
static __u32 lan, uplink;
static __u8 gate_mac[6], mac1[6] = { 2, 0, 0, 0, 0, 1 },
			 mac2[6] = { 2, 0, 0, 0, 0, 2 };
static int failures, ntests, nchecks;
static bool all_good;
static char case_id[256];

void log_die(const char *fmt, ...)
{
	va_list ap;

	printf("Bail out! ");
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	putchar('\n');
	exit(1);
}

static void end_case(void)
{
	const char *ok = all_good ? "ok" : "not ok";

	if (!case_id[0])
		return;
	ntests++;
	failures += !all_good;
	printf("%s %d %s # %d checks\n", ok, ntests, case_id, nchecks);
	fflush(stdout);
}

static void __printf(1, 2) begin(const char *fmt, ...)
{
	va_list ap;

	end_case();
	va_start(ap, fmt);
	vsnprintf(case_id, sizeof(case_id), fmt, ap);
	va_end(ap);
	all_good = true;
	nchecks = 0;
}

static bool __printf(2, 3) check(bool ok, const char *fmt, ...)
{
	va_list ap;

	nchecks++;
	if (ok)
		return true;
	all_good = false;
	printf("# FAIL ");
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	putchar('\n');
	return false;
}

static void sh(const char *cmd)
{
	if (system(cmd))
		die("%s", cmd);
}

static struct ip ip(const char *s)
{
	struct ip a = { .a[2] = htonl(0xffff) };

	if (inet_pton(AF_INET, s, &a.a[3]) != 1 &&
	    inet_pton(AF_INET6, s, a.a) != 1)
		die("%s: no address", s);
	return a;
}

static void put(struct bpf_map *map, const void *key, const void *value)
{
	if (bpf_map_update_elem(bpf_map__fd(map), key, value, BPF_ANY))
		die("map %s: %s", bpf_map__name(map), strerror(errno));
}

/* for maps written by the daemon */
#define put_data(map, key, ...)                                   \
	do {                                                      \
		if (!publish(bpf_map__fd(map), key, __VA_ARGS__)) \
			die("map %s: %s", bpf_map__name(map),     \
			    strerror(errno));                     \
	} while (0)

static void empty(struct bpf_map *map)
{
	char key[256];

	while (!bpf_map_get_next_key(bpf_map__fd(map), NULL, key))
		if (bpf_map_delete_elem(bpf_map__fd(map), key))
			die("map %s: %s", bpf_map__name(map), strerror(errno));
}

/* ---- packets */

struct pkt {
	const char *src;
	const char *dst;
	__u8 proto;
	__u16 sport;
	__u16 dport;
	__u8 flags;
	__u16 size;
	const __u8 *smac;
	const __u8 *dmac;
	/* IPv4: words of options. Both: offset in units of 8 bytes, MF, ID */
	__u8 options;
	__u16 frag;
	bool more;
	bool fragment;
	__u32 id;
	/* IPv6 headers before and after the fragment header */
	const __u8 *before;
	const __u8 *after;
	__u16 tag;
	int cut;
	/* payload, instead of size letters. whole is the payload size of the
	 * complete datagram, for its first fragment.
	 */
	const __u8 *data;
	__u16 whole;
};

static __u32 sum16(const void *data, size_t n, __u32 sum)
{
	const __u8 *b = data;
	size_t i;

	for (i = 0; i + 1 < n; i += 2)
		sum += b[i] << 8 | b[i + 1];
	if (n & 1)
		sum += b[n - 1] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return sum;
}

static __u32 pseudo(const struct ip *s, const struct ip *d, __u8 proto,
		    size_t n)
{
	bool v4 = !s->a[0] && s->a[2] == htonl(0xffff);

	return sum16(v4 ? &s->a[3] : s->a, v4 ? 4 : 16,
		     sum16(v4 ? &d->a[3] : d->a, v4 ? 4 : 16, proto + n));
}

static size_t extension(__u8 *at, __u8 *next, __u8 type)
{
	*next = type;
	memset(at, 0, 8);
	if (type == IPPROTO_AH)
		at[1] = 0;
	else
		at[2] = 1, at[3] = 4;
	return 8;
}

static void fill(__u8 *at, const struct pkt *p)
{
	if (p->data)
		memcpy(at, p->data, p->size);
	else
		memset(at, 'q', p->size);
}

static size_t build(__u8 *f, const struct pkt *p)
{
	struct ip s = ip(p->src), d = ip(p->dst);
	bool v6 = strchr(p->src, ':');
	size_t at = 12, l3, l4, i, len;
	struct ipv6hdr *ip6;
	struct tcphdr *th;
	struct udphdr *uh;
	struct iphdr *ip4;
	__be16 check;
	__u8 *next;

	memset(f, 0, 256);
	memcpy(f, p->dmac ? p->dmac : gate_mac, 6);
	memcpy(f + 6, p->smac ? p->smac : mac1, 6);
	if (p->tag) {
		f[at++] = p->tag >> 8;
		f[at++] = p->tag & 0xff;
		f[at++] = 0;
		f[at++] = 7;
	}
	f[at++] = v6 ? 0x86 : 0x08;
	f[at++] = v6 ? 0xdd : 0;
	l3 = at;
	if (v6) {
		ip6 = (void *)(f + l3);
		ip6->version = 6;
		ip6->hop_limit = 64;
		memcpy(&ip6->saddr, &s, 16);
		memcpy(&ip6->daddr, &d, 16);
		at += sizeof(*ip6);
		next = &ip6->nexthdr;
		for (i = 0; p->before && p->before[i] != 0xff; i++) {
			__u8 *h = f + at;

			at += extension(h, next, p->before[i]);
			next = h;
		}
		if (p->fragment) {
			__u8 *h = f + at;
			__be16 off = htons(p->frag << 3 | p->more);
			__be32 id = htonl(p->id);

			*next = IPPROTO_FRAGMENT;
			memset(h, 0, 8);
			memcpy(h + 2, &off, 2);
			memcpy(h + 4, &id, 4);
			at += 8;
			next = h;
		}
		for (i = 0; p->after && p->after[i] != 0xff; i++) {
			__u8 *h = f + at;

			at += extension(h, next, p->after[i]);
			next = h;
		}
		*next = p->proto;
	} else {
		ip4 = (void *)(f + l3);
		ip4->version = 4;
		ip4->ihl = 5 + p->options;
		ip4->ttl = 64;
		ip4->protocol = p->proto;
		ip4->id = htons(p->id);
		ip4->frag_off = htons(p->frag | (p->more ? 0x2000 : 0));
		ip4->saddr = s.a[3];
		ip4->daddr = d.a[3];
		at += ip4->ihl * 4;
		memset(f + l3 + 20, 1, p->options * 4);
	}
	l4 = at;
	if (p->frag) {
		memset(f + at, 'r', p->size);
		at += p->size;
	} else if (p->proto == IPPROTO_TCP) {
		th = (void *)(f + at);
		memset(th, 0, sizeof(*th));
		th->source = htons(p->sport);
		th->dest = htons(p->dport);
		th->seq = htonl(1000);
		th->ack_seq = htonl(p->flags & TH_ACK ? 2000 : 0);
		th->doff = 5;
		((__u8 *)th)[13] = p->flags;
		th->window = htons(1000);
		at += sizeof(*th);
		fill(f + at, p);
		at += p->size;
		len = at - l4;
		check = htons(
			~sum16(th, len, pseudo(&s, &d, IPPROTO_TCP, len)));
		th->check = (__force __sum16)check;
	} else if (p->proto == IPPROTO_UDP) {
		uh = (void *)(f + at);
		uh->source = htons(p->sport);
		uh->dest = htons(p->dport);
		uh->len = htons(sizeof(*uh) + (p->whole ? p->whole : p->size));
		uh->check = 0;
		at += sizeof(*uh);
		fill(f + at, p);
		at += p->size;
		len = at - l4;
		check = htons(
			~sum16(uh, len, pseudo(&s, &d, IPPROTO_UDP, len)));
		uh->check = (__force __sum16)(check ? check : htons(0xffff));
	} else {
		memset(f + at, 0, 8);
		f[at] = v6 ? 128 : 8;
		at += 8;
	}
	if (v6) {
		ip6->payload_len = htons(at - l3 - sizeof(*ip6));
	} else {
		ip4->tot_len = htons(at - l3);
		ip4->check =
			(__force __sum16)htons(~sum16(ip4, ip4->ihl * 4, 0));
	}
	return p->cut ? l3 + p->cut : at;
}

struct result {
	int err;
	int verdict;
	__u32 mark;
	__u32 priority;
	size_t n;
	__u8 f[4096];
};

static struct result run_frame(struct bpf_program *prog, const __u8 *f,
			       size_t n, __u32 ifindex, __u32 mark,
			       __u32 ingress, __u32 flags)
{
	LIBBPF_OPTS(bpf_test_run_opts, o);
	struct __sk_buff in = { .ifindex = ifindex,
				.mark = mark,
				.ingress_ifindex = ingress };
	struct __sk_buff out = {};
	struct result r = {};

	o.data_in = f;
	o.data_size_in = n;
	o.data_out = r.f;
	o.data_size_out = sizeof(r.f);
	o.ctx_in = &in;
	o.ctx_size_in = sizeof(in);
	o.ctx_out = &out;
	o.ctx_size_out = sizeof(out);
	o.flags = flags;
	r.err = bpf_prog_test_run_opts(bpf_program__fd(prog), &o);
	r.verdict = (int)o.retval;
	r.mark = out.mark;
	r.priority = out.priority;
	r.n = o.data_size_out;
	return r;
}

static struct result run(struct bpf_program *prog, const struct pkt *p,
			 __u32 ifindex)
{
	__u8 f[4096];
	size_t n = build(f, p);

	return run_frame(prog, f, n, ifindex, 0, 0, 0);
}

static struct result from_lan(const struct pkt *p)
{
	return run(skel->progs.lan_ingress, p, lan);
}

/* verify the checksums of the returned packet */
static bool sums_hold(const struct result *r, struct ip *s, struct ip *d)
{
	const __u8 *l3 = r->f + ETH_HLEN;
	size_t hl, len;
	__u8 proto;

	if (l3[0] >> 4 == 4) {
		*s = *d = (struct ip){ .a[2] = htonl(0xffff) };
		memcpy(&s->a[3], l3 + 12, 4);
		memcpy(&d->a[3], l3 + 16, 4);
		hl = (l3[0] & 15) * 4;
		proto = l3[9];
		len = (l3[2] << 8 | l3[3]) - hl;
		if (sum16(l3, hl, 0) != 0xffff)
			return false;
	} else {
		memcpy(s, l3 + 8, 16);
		memcpy(d, l3 + 24, 16);
		hl = 40;
		proto = l3[6];
		len = l3[4] << 8 | l3[5];
	}
	if (ETH_HLEN + hl + len != r->n)
		return false;
	if (proto == IPPROTO_ICMP)
		return sum16(l3 + hl, len, 0) == 0xffff;
	return sum16(l3 + hl, len, pseudo(s, d, proto, len)) == 0xffff;
}

static bool same(const struct ip *a, const char *b)
{
	struct ip want = ip(b);

	return !memcmp(a, &want, sizeof(want));
}

static struct flow_key key_of(const struct pkt *p, __u32 ifindex)
{
	return (struct flow_key){ .saddr = ip(p->src),
				  .daddr = ip(p->dst),
				  .sport = htons(p->sport),
				  .dport = htons(p->dport),
				  .proto = p->proto,
				  .ifindex = ifindex };
}

static struct flow *lan_flow(const struct pkt *p)
{
	struct flow_key k = key_of(p, lan);
	static struct flow f;

	return noted_read(bpf_map__fd(skel->maps.lan_flows), &k, &f) ? &f :
								       NULL;
}

static void put_flow(struct bpf_map *map, const struct pkt *p, __u32 ifindex,
		     struct flow f)
{
	struct flow_key k = key_of(p, ifindex);

	put(map, &k, &f);
}

static __u32 seconds(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
	return ts.tv_sec;
}

static void forget_flows(void)
{
	empty(skel->maps.lan_flows);
	empty(skel->maps.host_flows);
	empty(skel->maps.dns_nat);
	empty(skel->maps.dns_query_src);
	empty(skel->maps.frag_verdicts);
}

/* ---- policy used by all tests */

static void rule(struct rule *r, __u64 match, __u8 out)
{
	*r = (struct rule){ .match = match, .out = out };
}

static void set_gen(__u8 out, __u16 port, __u32 gen)
{
	struct outbound o = { .port = port, .gen = gen };

	put(skel->maps.outbounds, &(__u32){ out }, &o);
}

static __u64 netns_cookie(void)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	socklen_t len = sizeof(__u64);
	__u64 cookie = 0;

	getsockopt(fd, SOL_SOCKET, SO_NETNS_COOKIE, &cookie, &len);
	close(fd);
	return cookie;
}

static __u64 mac_id(const __u8 *mac)
{
	__u64 id = 0;

	memcpy(&id, mac, 6);
	return id;
}

static const char *own_cgroup_path(void)
{
	static char path[sizeof(CGROUP) + 512];
	FILE *f = fopen("/proc/self/cgroup", "r");
	char line[512];

	if (!f || !fgets(line, sizeof(line), f) || strncmp(line, "0::", 3))
		die("/proc/self/cgroup: no cgroup v2");
	fclose(f);
	*strchrnul(line, '\n') = 0;
	snprintf(path, sizeof(path), CGROUP "%s", line + 3);
	return path;
}

static __u64 own_cgroup(void)
{
	union {
		struct file_handle handle;
		char room[sizeof(struct file_handle) + sizeof(__u64)];
	} h = { .handle.handle_bytes = sizeof(__u64) };
	__u64 id;
	int mount;

	if (name_to_handle_at(AT_FDCWD, own_cgroup_path(), &h.handle, &mount,
			      0))
		die("%s: %s", own_cgroup_path(), strerror(errno));
	memcpy(&id, h.handle.f_handle, sizeof(id));
	return id;
}

static void answered(const struct domain_key *key, __u64 bits)
{
	struct known_domain known = { .bits = bits };

	put_data(skel->maps.domains, key, &known);
}

static void lan_answered(const __u8 *mac, const char *dst, __u64 bits)
{
	struct domain_key key = { .ip = ip(dst),
				  .kind = ASKED_BY_LAN,
				  .who = mac_id(mac) };

	answered(&key, bits);
}

/* The ID of a program is its position in this list. */
static void program_answered(__u64 cgroup, const char *proc, const char *dst,
			     __u64 bits)
{
	static struct program list[8];
	struct program who = { .cgroup = cgroup };
	struct domain_key key = { .ip = ip(dst), .kind = ASKED_BY_PROGRAM };
	__u64 n;

	strscpy(who.proc, proc, sizeof(who.proc));
	for (n = 0; list[n].cgroup && memcmp(&list[n], &who, sizeof(who)); n++)
		;
	if (n == ARRAY_SIZE(list) - 1)
		die("too many programs");
	list[n] = who;
	key.who = n + 1;
	put(skel->maps.programs, &who, &key.who);
	answered(&key, bits);
}

/* /proc has a resolution of 10 ms, so a process may have several possible IDs.
 */
static void process_answered(const char *dst, __u64 bits)
{
	struct domain_key key = { .ip = ip(dst), .kind = ASKED_BY_PROCESS };
	FILE *f = fopen("/proc/self/stat", "r");
	unsigned long long ticks, at;

	if (!f ||
	    fscanf(f,
		   "%*d %*s %*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %*u %*u %*d %*d %*d %*d %*d %*d %llu",
		   &ticks) != 1)
		die("/proc/self/stat");
	fclose(f);
	for (at = ticks * 10000000; at < (ticks + 1) * 10000000 + (1 << 20);
	     at += 1 << 20) {
		key.who = PROCESS_ID(getpid(), at);
		answered(&key, bits);
	}
}

static void forget_domains(void)
{
	empty(skel->maps.domains);
}

static void write_policy(void)
{
	struct config *cfg = &skel->bss->cfg;
	struct net_bits nets[] = {
		{ { ip("220.181.38.0"), 24, true }, B_CN },
		{ { ip("5.154.155.54"), 31, true }, B_CN },
		{ { ip("240e::"), 20, false }, B_CN },
		{ { ip("192.168.50.77"), 32, true }, B_SRC },
	};
	struct table *t = calloc(1, sizeof(*t));
	struct rule *r = skel->bss->routes;
	struct lpm4 k4;
	struct lpm6 k6;
	__u32 i;

	table_build(nets, ARRAY_SIZE(nets), t);
	bpf_map__set_max_entries(skel->maps.lpm4_pages, t->nlpm4_pages);
	bpf_map__set_max_entries(skel->maps.lpm4, t->nlpm4 + 1);
	bpf_map__set_max_entries(skel->maps.lpm6, t->nlpm6 + 1);
	bpf_map__set_max_entries(skel->maps.by_port, 16);
	bpf_map__set_max_entries(skel->maps.by_mac, 16);
	bpf_map__set_max_entries(skel->maps.flow_events, EVENT_RING);
	bpf_map__set_max_entries(skel->maps.exits, OUT_MAX);
	if (bpfroute_bpf__load(skel))
		die("load: %s", strerror(errno));
	memcpy(skel->bss->lpm4_top, t->lpm4_top, sizeof(t->lpm4_top));
	memcpy(skel->bss->class_bits, t->class_bits, sizeof(t->class_bits));
	for (i = 0; i < t->nlpm4_pages; i++)
		put(skel->maps.lpm4_pages, &i, &t->lpm4_pages[i]);
	for (i = 0; i < t->nlpm4; i++) {
		k4 = (struct lpm4){ t->lpm4[i].net.len,
				    t->lpm4[i].net.ip.a[3] };
		put(skel->maps.lpm4, &k4, &t->lpm4[i].bits);
	}
	for (i = 0; i < t->nlpm6; i++) {
		k6.len = t->lpm6[i].net.len;
		memcpy(k6.addr, &t->lpm6[i].net.ip, sizeof(k6.addr));
		put(skel->maps.lpm6, &k6, &t->lpm6[i].bits);
	}
	*cfg = (struct config){ .netns = netns_cookie(),
				.tcp_bits = B_TCP,
				.udp_bits = B_UDP,
				.stun_bits = B_STUN,
				.saddr_mask = B_SRC,
				.daddr_mask = B_CN,
				.id = 1,
				.mark_tproxy = MARK_TPROXY,
				.mark_direct = MARK_DIRECT,
				.mark_hijack = MARK_HIJACK,
				.relay_port = RELAY,
				.ndns = 1,
				.monitor = 1 };
	rule(&skel->bss->dns_rules[0], B_DNS, DNS_HIJACK);
	rule(r++, B_LAN | B_MAC2, HK);
	rule(r++, B_SRC, HK);
	rule(r++, B_LAN | B_DOT, OUT_REJECT);
	rule(r++, B_STUN_PORT, OUT_REJECT);
	rule(r++, B_STUN | B_CN, OUT_REJECT);
	rule(r++, B_DOMAIN, HK);
	rule(r++, B_CN, DIRECT);
	rule(r++, 0, MAIN);
	cfg->nroutes = r - skel->bss->routes;
	set_gen(MAIN, 3000, 1);
	set_gen(HK, 3001, 1);
	set_gen(DIRECT, 0, 1);
	put(skel->maps.by_port, &(__u16){ 53 }, &(__u64){ B_DNS });
	put(skel->maps.by_port, &(__u16){ 853 }, &(__u64){ B_DOT });
	put(skel->maps.by_port, &(__u16){ 3478 }, &(__u64){ B_STUN_PORT });
	put(skel->maps.proxy_ports, &(__u16){ 3000 }, &(__u8){ MAIN });
	put(skel->maps.proxy_ports, &(__u16){ 3001 }, &(__u8){ HK });
	put(skel->maps.by_mac, &(struct mac){ .a = { 2, 0, 0, 0, 0, 2 } },
	    &(__u64){ B_MAC2 });
	put(skel->maps.by_iif, &lan, &(__u64){ B_LAN });
	put_data(skel->maps.dev_addrs, &lan,
		 &(struct dev_addrs){ ip("192.168.50.1"), ip("fd50::1") });
	put(skel->maps.local_addrs, &(struct ip[]){ ip("192.168.50.1") },
	    &(__u8){ 1 });
	put(skel->maps.local_addrs, &(struct ip[]){ ip("fd50::1") },
	    &(__u8){ 1 });
	put(skel->maps.local_addrs, &(struct ip[]){ ip("10.99.0.2") },
	    &(__u8){ 1 });
	put(skel->maps.local_addrs, &(struct ip[]){ ip("fd99::2") },
	    &(__u8){ 1 });
	free(t);
}

/* ---- cases */

static const struct side {
	const char *name, *src, *gate, *foreign, *cn, *local;
} sides[] = {
	{ "v4", "192.168.50.10", "192.168.50.1", "8.8.8.8", "220.181.38.148",
	  "10.99.0.2" },
	{ "v6", "fd50::10", "fd50::1", "2001:4860:4860::8888", "240e::148",
	  "fd99::2" },
};

#define for_each_side(s) \
	for (const struct side *s = sides; s < sides + ARRAY_SIZE(sides); s++)

static int route_to(const char *dst, __u16 port, __u64 bits, bool stun)
{
	struct route_query query = { .bits = bits,
				     .to = { ip(dst), htons(port) },
				     .stun = stun };
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &query,
		    .data_size_in = sizeof(query));

	if (bpf_prog_test_run_opts(bpf_program__fd(skel->progs.route), &opts))
		die("route: %s", strerror(errno));
	return opts.retval;
}

/* Connect from this process, through the programs of its cgroup. */
static int connects_to(const char *dst)
{
	struct ip to = ip(dst);
	bool v4 = to.a[2] == htonl(0xffff);
	struct sockaddr_in6 a6 = { .sin6_family = AF_INET6,
				   .sin6_port = htons(443) };
	struct sockaddr_in a4 = { .sin_family = AF_INET,
				  .sin_port = htons(443),
				  .sin_addr.s_addr = to.a[3] };
	int fd =
		socket(v4 ? AF_INET : AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
	struct sock_info info;

	memcpy(&a6.sin6_addr, &to, sizeof(to));
	if (fd < 0)
		die("socket: %s", strerror(errno));
	/* the program decides before the route lookup */
	(void)connect(fd, v4 ? (void *)&a4 : (void *)&a6,
		      v4 ? sizeof(a4) : sizeof(a6));
	if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.sock_info), &fd, &info))
		die("map sock_info: %s", strerror(errno));
	close(fd);
	return info.held.out;
}

/* Two domains with the same address: each client matches the name it resolved
 * last.
 */
static void test_who_asked(void)
{
	static const __u8 mac3[6] = { 2, 0, 0, 0, 0, 3 }, none[6];
	struct bpf_program *progs[] = { skel->progs.sock_create,
					skel->progs.connect4,
					skel->progs.connect6 };
	struct bpf_link *links[ARRAY_SIZE(progs)];
	int cgroup = open(own_cgroup_path(), O_RDONLY | O_DIRECTORY);
	__u64 own = own_cgroup();

	for (size_t i = 0; i < ARRAY_SIZE(progs); i++) {
		links[i] = bpf_program__attach_cgroup(progs[i], cgroup);
		if (!links[i])
			die("attach: %s", strerror(errno));
	}

	begin("[DOM-08] an address matches the domains last resolved by the source of the connection");
	for_each_side(s) {
		const struct {
			const char *what;
			const __u8 *mac;
			int want;
		} t[] = {
			{ "resolved a domain", mac1, HK },
			{ "resolved a name without a rule", mac3, MAIN },
			{ "no queries, no MAC address", none, MAIN },
		};

		forget_flows();
		forget_domains();
		lan_answered(mac1, s->foreign, B_DOMAIN);
		lan_answered(mac3, s->foreign, 0);
		for (size_t i = 0; i < ARRAY_SIZE(t); i++) {
			struct pkt p = { s->src,	  s->foreign, 6,
					 6100 + i,	  443,	      TH_SYN,
					 .smac = t[i].mac };
			struct flow *f;

			from_lan(&p);
			f = lan_flow(&p);
			check(f && f->out == t[i].want, "%s, %s: %d", s->name,
			      t[i].what, f ? f->out : -1);
		}
		check(connects_to(s->foreign) == MAIN,
		      "%s: resolved by LAN devices only", s->name);
		program_answered(own, "grop", s->foreign, B_DOMAIN);
		check(connects_to(s->foreign) == MAIN,
		      "%s: resolved by another program of the unit", s->name);
		program_answered(own + 1, "prog", s->foreign, B_DOMAIN);
		check(connects_to(s->foreign) == MAIN,
		      "%s: resolved by the same program in another unit",
		      s->name);
		program_answered(own, "prog", s->foreign, B_DOMAIN);
		check(connects_to(s->foreign) == HK,
		      "%s: resolved by another process of the program",
		      s->name);
		process_answered(s->foreign, 0);
		check(connects_to(s->foreign) == MAIN,
		      "%s: the process resolved a name without a rule",
		      s->name);
		process_answered(s->foreign, B_DOMAIN);
		program_answered(own, "prog", s->foreign, 0);
		check(connects_to(s->foreign) == HK,
		      "%s: resolved by the process, then by another one",
		      s->name);
		put(skel->maps.flushes, &(__u32){ 0 }, &(__u32){ 1 });
		check(connects_to(s->foreign) == MAIN, "%s: after a flush",
		      s->name);
		put(skel->maps.flushes, &(__u32){ 0 }, &(__u32){ 0 });
	}
	for (size_t i = 0; i < ARRAY_SIZE(progs); i++)
		bpf_link__destroy(links[i]);
	close(cgroup);
	forget_flows();
	forget_domains();
}

static void test_route_program(void)
{
	static const struct {
		const char *dst;
		__u16 port;
		int want;
		__u64 bits;
	} t[] = {
		{ "8.8.8.8", 443, MAIN },
		{ "2001:4860:4860::8888", 443, MAIN },
		{ "220.181.38.0", 80, DIRECT },
		{ "220.181.38.255", 80, DIRECT },
		{ "220.181.39.0", 80, MAIN },
		{ "220.181.37.255", 80, MAIN },
		{ "5.154.155.54", 80, DIRECT },
		{ "5.154.155.55", 80, DIRECT },
		{ "5.154.155.53", 80, MAIN },
		{ "5.154.155.56", 80, MAIN },
		{ "240e::148", 80, DIRECT },
		{ "240e:fff:ffff:ffff:ffff:ffff:ffff:ffff", 80, DIRECT },
		{ "240f::", 80, MAIN },
		{ "8.8.8.8", 3478, OUT_REJECT },
		{ "151.101.65.140", 80, HK, B_DOMAIN },
		{ "220.181.38.0", 80, HK, B_DOMAIN },
		{ "10.99.0.2", 80, OUT_LOCAL, B_DOMAIN },
		{ "127.0.0.1", 80, OUT_LOCAL },
		{ "0.0.0.0", 80, OUT_LOCAL },
		{ "224.0.0.1", 80, OUT_LOCAL },
		{ "239.255.255.255", 80, OUT_LOCAL },
		{ "240.0.0.1", 80, MAIN },
		{ "255.255.255.255", 80, OUT_LOCAL },
		{ "10.99.0.2", 80, OUT_LOCAL },
		{ "::1", 80, OUT_LOCAL },
		{ "::", 80, OUT_LOCAL },
		{ "fe80::1", 80, OUT_LOCAL },
		{ "febf::1", 80, OUT_LOCAL },
		{ "fec0::1", 80, MAIN },
		{ "ff02::1", 80, OUT_LOCAL },
		{ "fd99::2", 80, OUT_LOCAL },
	};
	size_t i;
	int got;

	begin("[POL-01] outbound of an address and a port");
	for (i = 0; i < ARRAY_SIZE(t); i++) {
		got = route_to(t[i].dst, t[i].port, t[i].bits, false);
		check(got == t[i].want, "%s %u: %d, expected %d", t[i].dst,
		      t[i].port, got, t[i].want);
	}
}

static void test_judged(void)
{
	struct result r;
	struct flow *f;

	for_each_side(s) {
		struct {
			struct pkt p;
			int verdict;
			__u32 mark;
			int out;
		} t[] = {
			{ { s->src, s->foreign, 6, 4000, 443, TH_SYN },
			  -1,
			  MARK_TPROXY,
			  MAIN },
			{ { s->src, s->foreign, 17, 4000, 443, .size = 9 },
			  -1,
			  MARK_TPROXY,
			  MAIN },
			{ { s->src, s->cn, 6, 4001, 443, TH_SYN },
			  -1,
			  MARK_DIRECT,
			  DIRECT },
			{ { s->src, s->cn, 17, 4001, 443, .size = 9 },
			  -1,
			  MARK_DIRECT,
			  DIRECT },
			{ { s->src, s->cn, 6, 4002, 443, TH_SYN, .smac = mac2 },
			  -1,
			  MARK_TPROXY,
			  HK },
			{ { s->src, s->foreign, 6, 4003, 853, TH_SYN },
			  REDIRECT,
			  0,
			  OUT_REJECT },
			{ { s->src, s->foreign, 17, 4003, 3478, .size = 1 },
			  REDIRECT,
			  0,
			  OUT_REJECT },
			{ { s->src, s->foreign, 6, 4004, 853, TH_SYN,
			    .smac = mac2 },
			  -1,
			  MARK_TPROXY,
			  HK },
		};

		begin("[LI-01] %s: the first packet of a LAN device is matched and recorded",
		      s->name);
		forget_flows();
		for (size_t i = 0; i < ARRAY_SIZE(t); i++) {
			r = from_lan(&t[i].p);
			f = lan_flow(&t[i].p);
			check(!r.err && r.verdict == t[i].verdict &&
				      r.mark == t[i].mark,
			      "%zu: verdict %d mark %u", i, r.verdict, r.mark);
			check(f && f->out == t[i].out &&
				      f->gen == (t[i].out == OUT_REJECT ? 0 :
									  1) &&
				      f->noted.source ==
					      mac_id(t[i].p.smac ? t[i].p.smac :
								   mac1) &&
				      f->kind == FLOW_DECIDED,
			      "%zu: recorded as %d", i, f ? f->out : -1);
		}
	}
	begin("[LI-02] matching the source address of a LAN device");
	r = from_lan(&(struct pkt){ "192.168.50.77", "220.181.38.148", 6, 1, 80,
				    TH_SYN });
	check(r.verdict == -1 && r.mark == MARK_TPROXY, "%d %u", r.verdict,
	      r.mark);
	f = lan_flow(
		&(struct pkt){ "192.168.50.77", "220.181.38.148", 6, 1, 80 });
	check(f && f->out == HK, "out %d", f ? f->out : -1);
}

static struct flow_key moved;
static int nmoved;

static int on_moved(void *ctx, void *data, size_t size)
{
	(void)ctx;
	if (size == sizeof(moved))
		memcpy(&moved, data, size);
	nmoved++;
	return 0;
}

/* The packet has mark, and the daemon was told or not that its path changed. */
static void moves(struct ring_buffer *ring, const char *what,
		  const struct pkt *p, __u32 mark, bool told)
{
	struct flow_key key = key_of(p, lan);
	struct result r;

	ring_buffer__consume(ring);
	nmoved = 0;
	r = from_lan(p);
	ring_buffer__consume(ring);
	check(r.verdict == -1 && r.mark == mark, "%s: %d %u", what, r.verdict,
	      r.mark);
	check(nmoved == told && (!told || !memcmp(&moved, &key, sizeof(key))),
	      "%s: told %d times", what, nmoved);
}

static void test_moved(void)
{
	struct ring_buffer *ring = ring_buffer__new(
		bpf_map__fd(skel->maps.moved_flows), on_moved, NULL, NULL);
	int room = bpf_map__max_entries(skel->maps.moved_flows) /
		   (sizeof(struct flow_key) + BPF_RINGBUF_HDR_SZ);
	int i;

	if (!ring)
		die("ring buffer: %s", strerror(errno));
	for_each_side(s) {
		struct pkt syn = { s->src, s->foreign, 6, 4200, 80, TH_SYN };
		struct pkt udp = { s->src, s->foreign, 17, 4200, 80, .size = 1 };
		struct flow idle = { .noted.source = mac_id(mac1),
				     .noted.state =
					     NOTED_STATE(0, seconds() - 121),
				     .gen = 1,
				     .out = MAIN };
		struct flow direct = idle, removed = idle;

		direct.out = DIRECT;
		removed.gen = 0;
		begin("[LI-11] %s: the daemon is told when the path of a flow changes",
		      s->name);
		forget_flows();
		moves(ring, "new flow", &udp, MARK_TPROXY, false);
		moves(ring, "existing flow", &udp, MARK_TPROXY, false);
		put_flow(skel->maps.lan_flows, &udp, lan, idle);
		moves(ring, "same outbound", &udp, MARK_TPROXY, false);
		put_flow(skel->maps.lan_flows, &udp, lan, direct);
		moves(ring, "direct before", &udp, MARK_TPROXY, true);
		put_flow(skel->maps.lan_flows, &syn, lan, direct);
		check(from_lan(&syn).verdict == TCX_DROP, "tcp: SYN dropped");
		nmoved = 0;
		ring_buffer__consume(ring);
		check(nmoved == 1, "tcp: told %d times", nmoved);
		moves(ring, "tcp: next SYN", &syn, MARK_TPROXY, false);
		put_flow(skel->maps.lan_flows, &udp, lan, removed);
		moves(ring, "outbound replaced", &udp, MARK_TPROXY, true);

		begin("[LI-12] %s: while the daemon cannot be told, the packets are dropped",
		      s->name);
		for (i = 0; i <= room; i++) {
			put_flow(skel->maps.lan_flows, &udp, lan, direct);
			if (from_lan(&udp).verdict == TCX_DROP)
				break;
		}
		check(i > 0 && i <= room, "%d of %d", i, room);
		check(from_lan(&udp).verdict == TCX_DROP, "again");
		ring_buffer__consume(ring);
		moves(ring, "after the daemon has caught up", &udp, MARK_TPROXY,
		      true);
	}
	ring_buffer__free(ring);
	forget_flows();
}

static void test_constant(void)
{
	__u32 now = seconds();
	struct result r;
	struct flow *f;

	for_each_side(s) {
		struct pkt syn = { s->src, s->foreign, 6, 4100, 80, TH_SYN };
		struct pkt ack = { s->src, s->foreign, 6, 4100, 80, TH_ACK, 10 };
		struct pkt udp = { s->src, s->foreign, 17, 4100, 80, .size = 1 };
		struct flow held = { .noted.source = mac_id(mac1),
				     .noted.state = NOTED_STATE(0, now),
				     .gen = 1,
				     .out = DIRECT };
		struct flow old = held;

		begin("[LI-03] %s: a flow keeps its outbound when the rules change",
		      s->name);
		forget_flows();
		put_flow(skel->maps.lan_flows, &ack, lan, held);
		put_flow(skel->maps.lan_flows, &udp, lan, held);
		r = from_lan(&ack);
		check(r.verdict == -1 && r.mark == MARK_DIRECT, "tcp: %d %u",
		      r.verdict, r.mark);
		r = from_lan(&udp);
		check(r.verdict == -1 && r.mark == MARK_DIRECT, "udp: %d %u",
		      r.verdict, r.mark);
		/* the first one is dropped, see LI-11 */
		from_lan(&syn);
		r = from_lan(&syn);
		check(r.verdict == -1 && r.mark == MARK_TPROXY,
		      "new SYN is matched again: %d %u", r.verdict, r.mark);

		begin("[LI-04] %s: a UDP flow is matched again after 120 s without packets, a TCP flow is not",
		      s->name);
		old.noted.state = NOTED_STATE(0, now - 121);
		put_flow(skel->maps.lan_flows, &ack, lan, old);
		put_flow(skel->maps.lan_flows, &udp, lan, old);
		r = from_lan(&ack);
		check(r.mark == MARK_DIRECT, "tcp: %u", r.mark);
		r = from_lan(&udp);
		check(r.mark == MARK_TPROXY, "udp: %u", r.mark);
		old.noted.state = NOTED_STATE(0, now - 100);
		put_flow(skel->maps.lan_flows, &udp, lan, old);
		r = from_lan(&udp);
		f = lan_flow(&udp);
		check(r.mark == MARK_DIRECT && f &&
			      NOTED_SEEN(f->noted.state) - now < 5,
		      "udp after 100 s: %u", r.mark);

		begin("[LI-05] %s: a flow is not shared with another sender",
		      s->name);
		put_flow(skel->maps.lan_flows, &ack, lan, held);
		put_flow(skel->maps.lan_flows, &udp, lan, held);
		ack.smac = mac2;
		udp.smac = mac2;
		r = from_lan(&ack);
		check(r.verdict == REDIRECT, "tcp without a connection: %d",
		      r.verdict);
		r = from_lan(&udp);
		check(r.verdict == -1 && r.mark == MARK_TPROXY,
		      "udp matched for its sender: %d %u", r.verdict, r.mark);
		ack.smac = NULL;
		udp.smac = NULL;

		begin("[LI-06] %s: flows end when their outbound is replaced by another",
		      s->name);
		put_flow(skel->maps.lan_flows, &ack, lan, held);
		put_flow(skel->maps.lan_flows, &udp, lan, held);
		set_gen(DIRECT, 0, 2);
		r = from_lan(&ack);
		check(r.verdict == REDIRECT, "tcp: %d", r.verdict);
		r = from_lan(&udp);
		check(r.mark == MARK_TPROXY, "udp: %u", r.mark);
		set_gen(DIRECT, 0, 1);
	}
}

static void test_whose(void)
{
	struct result r;
	size_t i;

	begin("[LI-07] source address not routed to the ingress interface: dropped");
	forget_flows();
	{
		const struct pkt t[] = {
			{ "1.2.3.4", "8.8.8.8", 6, 1, 80, TH_SYN },
			{ "1.2.3.4", "8.8.8.8", 17, 1, 80, .size = 1 },
			{ "10.99.0.9", "8.8.8.8", 17, 1, 80, .size = 1 },
			{ "127.0.0.1", "8.8.8.8", 17, 1, 80, .size = 1 },
			{ "192.168.50.1", "8.8.8.8", 17, 1, 80, .size = 1 },
			{ "2001:db8::1", "2001:4860:4860::8888", 6, 1, 80,
			  TH_SYN },
			{ "fd99::9", "2001:4860:4860::8888", 17, 1, 80,
			  .size = 1 },
			{ "::1", "2001:4860:4860::8888", 17, 1, 80, .size = 1 },
			{ "fd50::1", "2001:4860:4860::8888", 17, 1, 80,
			  .size = 1 },
			{ "1.2.3.4", "8.8.8.8", 17, 1, 53, .size = 20 },
			{ "1.2.3.4", "192.168.50.1", 17, 1, 53, .size = 20 },
		};

		for (i = 0; i < ARRAY_SIZE(t); i++) {
			r = from_lan(&t[i]);
			check(r.verdict == TCX_DROP && !lan_flow(&t[i]),
			      "%s: %d", t[i].src, r.verdict);
		}
	}

	begin("[LI-10] interface with forwarding disabled: packets of LAN devices are dropped");
	sh("sysctl -qw net.ipv4.conf.lan0.forwarding=0 net.ipv6.conf.lan0.forwarding=0");
	for_each_side(s) {
		r = from_lan(
			&(struct pkt){ s->src, s->foreign, 6, 2, 80, TH_SYN });
		check(r.verdict == TCX_DROP, "%s: %d", s->name, r.verdict);
	}
	sh("sysctl -qw net.ipv4.conf.lan0.forwarding=1 net.ipv6.conf.lan0.forwarding=1");

	begin("[LI-08] packets not from a LAN device are not changed");
	{
		struct pkt p = {
			"192.168.50.10", "8.8.8.8", 6, 1, 3478, TH_SYN
		};

		r = run(skel->progs.lan_ingress, &p, uplink);
		check(r.verdict == TCX_NEXT && !r.mark, "%d %u", r.verdict,
		      r.mark);
	}

	begin("[LI-09] protocols other than TCP and UDP are left to the firewall, unmarked");
	for_each_side(s) {
		struct pkt p = { s->src, s->foreign,
				 s == sides ? IPPROTO_ICMP : IPPROTO_ICMPV6 };

		r = from_lan(&p);
		check(r.verdict == TCX_NEXT && !r.mark, "%s: %d %u", s->name,
		      r.verdict, r.mark);
	}
	{
		__u8 arp[60] = { [12] = 0x08, [13] = 0x06, [15] = 1 };

		memcpy(arp + 6, mac1, 6);
		r = run_frame(skel->progs.lan_ingress, arp, sizeof(arp), lan, 0,
			      0, 0);
		check(r.verdict == TCX_NEXT && !r.mark, "arp: %d", r.verdict);
	}
}

static void test_no_connection(void)
{
	static const struct {
		__u8 flags;
		__u16 size;
		__u32 seq, ack;
		__u8 want;
	} t[] = {
		{ TH_ACK, 0, 2000, 0, TH_RST },
		{ TH_ACK | TH_PUSH, 10, 2000, 0, TH_RST },
		{ TH_FIN, 7, 0, 1008, TH_RST | TH_ACK },
		{ TH_SYN | TH_ACK, 0, 2000, 0, TH_RST },
		{ TH_FIN | TH_ACK, 0, 2000, 0, TH_RST },
		{ 0, 5, 0, 1005, TH_RST | TH_ACK },
	};
	const struct tcphdr *th;
	struct result r;
	struct ip a, b;

	for_each_side(s) {
		int hl = s == sides ? 20 : 40;

		begin("[REJ-01] %s: a TCP segment without a connection is reset as described in RFC 9293 3.10.7.1",
		      s->name);
		forget_flows();
		for (size_t i = 0; i < ARRAY_SIZE(t); i++) {
			struct pkt p = { s->src, s->foreign, 6,	       4200,
					 80,	 t[i].flags, t[i].size };

			r = from_lan(&p);
			th = (void *)(r.f + ETH_HLEN + hl);
			if (!check(r.verdict == REDIRECT &&
					   r.n == (size_t)ETH_HLEN + hl + 20,
				   "%zu: %d, %zu bytes", i, r.verdict, r.n))
				continue;
			check(sums_hold(&r, &a, &b), "%zu: checksums", i);
			check(same(&a, s->foreign) && same(&b, s->src) &&
				      th->source == htons(80) &&
				      th->dest == htons(4200),
			      "%zu: addresses or ports", i);
			check(((const __u8 *)th)[13] == t[i].want &&
				      ntohl(th->seq) == t[i].seq &&
				      ntohl(th->ack_seq) == t[i].ack &&
				      th->doff == 5 && !th->window,
			      "%zu: flags %#x seq %u ack %u", i,
			      ((const __u8 *)th)[13], ntohl(th->seq),
			      ntohl(th->ack_seq));
			check(!memcmp(r.f, mac1, 6) &&
				      !memcmp(r.f + 6, gate_mac, 6),
			      "%zu: hardware addresses", i);
		}

		begin("[REJ-02] %s: no response to a RST, a truncated segment, or a broadcast or multicast frame",
		      s->name);
		{
			__u8 f[4096],
				all[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
				other[6] = { 2, 9, 9, 9, 9, 9 };
			struct pkt p = {
				s->src, s->foreign, 6, 4201, 80, TH_RST
			};
			size_t n;

			r = from_lan(&p);
			check(r.verdict == TCX_DROP, "reset: %d", r.verdict);
			p.flags = TH_ACK;
			p.dmac = all;
			r = from_lan(&p);
			check(r.verdict == TCX_DROP, "broadcast: %d",
			      r.verdict);
			p.dmac = other;
			r = from_lan(&p);
			check(r.verdict == TCX_DROP, "another MAC address: %d",
			      r.verdict);
			p.dmac = NULL;
			n = build(f, &p);
			f[ETH_HLEN + hl + 12] = 0x40;
			r = run_frame(skel->progs.lan_ingress, f, n, lan, 0, 0,
				      0);
			check(r.verdict == TCX_DROP,
			      "a header length below 20: %d", r.verdict);
			f[ETH_HLEN + hl + 12] = 0xf0;
			r = run_frame(skel->progs.lan_ingress, f, n, lan, 0, 0,
				      0);
			check(r.verdict == TCX_DROP,
			      "a header longer than the packet: %d", r.verdict);
			n = build(f, &p);
			f[ETH_HLEN + (hl == 20 ? 2 : 4)] = 0x7f;
			r = run_frame(skel->progs.lan_ingress, f, n, lan, 0, 0,
				      0);
			check(r.verdict == TCX_DROP,
			      "a length beyond the frame: %d", r.verdict);
		}
	}
}

static void test_refused(void)
{
	static const __u16 sizes[] = { 1,   2,	 3,    4,    100,  519,
				       520, 521, 1183, 1184, 1185, 1400 };
	struct result r;
	struct ip a, b;

	for_each_side(s) {
		int hl = s == sides ? 20 : 40, cap = s == sides ? 548 : 1232;

		begin("[REJ-03] %s: rejected datagram: port unreachable, quoting up to %d bytes",
		      s->name, s == sides ? 548 : 1232);
		for (size_t i = 0; i < ARRAY_SIZE(sizes); i++) {
			struct pkt p = {
				s->src,	  s->foreign, 17,
				4300 + i, 3478,	      .size = sizes[i]
			};
			int whole = hl + 8 + sizes[i],
			    quote = whole < cap ? whole : cap;
			const __u8 *icmp = r.f + ETH_HLEN + hl;
			__u8 f[4096];

			build(f, &p);
			r = from_lan(&p);
			if (!check(r.verdict == REDIRECT &&
					   r.n == (size_t)ETH_HLEN + hl + 8 +
							   quote,
				   "%u: %d, %zu bytes", sizes[i], r.verdict,
				   r.n))
				continue;
			check(sums_hold(&r, &a, &b), "%u: checksums", sizes[i]);
			check(same(&a, s->gate) && same(&b, s->src),
			      "%u: addresses", sizes[i]);
			check(icmp[0] == (hl == 20 ? ICMP_DEST_UNREACH :
						     ICMPV6_DEST_UNREACH) &&
				      icmp[1] ==
					      (hl == 20 ?
						       ICMP_PORT_UNREACH :
						       ICMPV6_PORT_UNREACH) &&
				      !memcmp(icmp + 8, f + ETH_HLEN, quote),
			      "%u: type %u code %u or quote", sizes[i], icmp[0],
			      icmp[1]);
		}

		begin("[REJ-04] %s: rejected flow: at most one ICMP error per second",
		      s->name);
		{
			struct pkt p = { s->src, s->foreign, 17,
					 4400,	 3478,	     .size = 1 };
			__u32 at;
			int n = 0, i;

			do {
				at = seconds();
				p.sport++;
				for (i = n = 0; i < 20; i++)
					n += from_lan(&p).verdict == REDIRECT;
			} while (seconds() != at);
			check(n == 1, "%d responses", n);
			sleep(2);
			r = from_lan(&p);
			check(r.verdict == REDIRECT, "later: %d", r.verdict);
		}
	}
	begin("[REJ-05] rejected TCP with IP options or extension headers: port unreachable");
	{
		static const __u8 dest[] = { IPPROTO_DSTOPTS, 0xff };

		r = from_lan(&(struct pkt){ "192.168.50.10", "8.8.8.8", 6, 7,
					    3478, TH_SYN, .options = 1 });
		check(r.verdict == REDIRECT &&
			      r.f[ETH_HLEN + 9] == IPPROTO_ICMP &&
			      sums_hold(&r, &a, &b),
		      "v4: %d", r.verdict);
		r = from_lan(&(struct pkt){ "fd50::10", "2001:4860:4860::8888",
					    6, 7, 3478, TH_SYN,
					    .before = dest });
		check(r.verdict == REDIRECT &&
			      r.f[ETH_HLEN + 6] == IPPROTO_ICMPV6 &&
			      sums_hold(&r, &a, &b),
		      "v6: %d", r.verdict);
	}
}

static void test_hijacked(void)
{
	struct result r, back;
	struct flow *f;
	struct ip a, b;

	for_each_side(s) {
		const struct {
			const char *dst;
			__u8 proto;
		} t[] = { { s->foreign, 17 },
			  { s->foreign, 6 },
			  { s->gate, 17 },
			  { s->gate, 6 } };

		begin("[DNSL-01] %s: a query of a LAN device is redirected to the relay, the response has the original address",
		      s->name);
		forget_flows();
		for (size_t i = 0; i < ARRAY_SIZE(t); i++) {
			struct pkt p = { s->src, t[i].dst, t[i].proto, 4500 + i,
					 53,	 TH_SYN,   20 };
			struct pkt ans = { s->gate, s->src,   t[i].proto,
					   RELAY,   4500 + i, TH_SYN | TH_ACK,
					   40 };
			struct dns_query_key who = { .proto = t[i].proto };
			struct dns_query_src query = {};
			const __u8 *l4;

			r = from_lan(&p);
			who.number = r.priority;
			if (p.proto == IPPROTO_TCP) {
				who.from = ip(s->src);
				who.to = ip(s->gate);
				who.port = htons(p.sport);
				who.number = 1000;
			}
			l4 = r.f + ETH_HLEN + (s == sides ? 20 : 40);
			check(r.verdict == TCX_NEXT && r.mark == MARK_HIJACK,
			      "%zu: %d %u", i, r.verdict, r.mark);
			check(sums_hold(&r, &a, &b) && same(&a, s->src) &&
				      same(&b, s->gate) &&
				      (l4[2] << 8 | l4[3]) == RELAY,
			      "%zu: wrong address or port", i);
			f = lan_flow(&p);
			check(f && f->kind == FLOW_NAT && f->out == OUT_LOCAL,
			      "%zu: wrong NAT entry", i);
			check(noted_read(bpf_map__fd(skel->maps.dns_query_src),
					 &who, &query) &&
				      query.bits & B_LAN &&
				      query.ifindex == lan &&
				      query.noted.source == mac_id(mac1),
			      "%zu: client not known to the relay", i);
			back = run(skel->progs.lan_egress, &ans, lan);
			l4 = back.f + ETH_HLEN + (s == sides ? 20 : 40);
			check(back.verdict == TCX_NEXT &&
				      sums_hold(&back, &a, &b) &&
				      same(&a, t[i].dst) && same(&b, s->src) &&
				      (l4[0] << 8 | l4[1]) == 53,
			      "%zu: response", i);
		}

		begin("[DNSL-02] %s: a fragmented query, or one without a local address to redirect to, is dropped",
		      s->name);
		{
			struct pkt p = { s->src,       s->foreign,
					 17,	       4600,
					 53,	       .size = 16,
					 .more = true, .fragment = true,
					 .id = 77 };
			struct dev_addrs none = {}, had = { ip("192.168.50.1"),
							    ip("fd50::1") };

			r = from_lan(&p);
			check(r.verdict == TCX_DROP, "first fragment: %d",
			      r.verdict);
			p.frag = 3;
			p.more = false;
			r = from_lan(&p);
			check(r.verdict == TCX_DROP, "later fragment: %d",
			      r.verdict);
			put_data(skel->maps.dev_addrs, &lan, &none);
			r = from_lan(&(struct pkt){ s->src, s->foreign, 17,
						    4601, 53, .size = 16 });
			check(r.verdict != TCX_NEXT && !r.mark,
			      "no local address: %d", r.verdict);
			put_data(skel->maps.dev_addrs, &lan, &had);
		}

		begin("[DNSL-06] %s: two LAN devices with the same source address and port are distinguished",
		      s->name);
		{
			struct pkt p = { s->src, s->foreign, 17,
					 4650,	 53,	     .size = 16 };
			struct dns_query_key first = { .proto = 17 },
					     second = first;
			struct dns_query_src query = {};
			int fd = bpf_map__fd(skel->maps.dns_query_src);

			first.number = from_lan(&p).priority;
			p.smac = mac2;
			second.number = from_lan(&p).priority;
			check(first.number && second.number &&
				      first.number != second.number,
			      "%u %u", first.number, second.number);
			check(noted_read(fd, &first, &query) &&
				      query.noted.source == mac_id(mac1),
			      "first: %llx", query.noted.source);
			check(noted_read(fd, &second, &query) &&
				      query.noted.source == mac_id(mac2),
			      "second: %llx", query.noted.source);
		}

		begin("[DNSL-03] %s: a flow to the previous port of the relay is matched again",
		      s->name);
		{
			struct pkt p = { s->src, s->foreign, 17,
					 4700,	 53,	     .size = 16 };
			struct flow old = {
				.noted.source = mac_id(mac1),
				.noted.state = NOTED_STATE(0, seconds()),
				.out = OUT_LOCAL,
				.kind = FLOW_NAT,
				.to = { ip(s->gate), htons(5299), 0 }
			};

			put_flow(skel->maps.lan_flows, &p, lan, old);
			r = from_lan(&p);
			f = lan_flow(&p);
			check(r.verdict == TCX_NEXT && r.mark == MARK_HIJACK &&
				      f && f->to.port == htons(RELAY),
			      "%d %u", r.verdict, r.mark);
		}
	}
	begin("[DNSL-04] a datagram without a checksum is redirected without one");
	{
		struct pkt p = { "192.168.50.10", "8.8.8.8", 17, 4800, 53,
				 .size = 20 };
		__u8 frame[4096];
		size_t n = build(frame, &p);

		frame[ETH_HLEN + 26] = 0;
		frame[ETH_HLEN + 27] = 0;
		r = run_frame(skel->progs.lan_ingress, frame, n, lan, 0, 0, 0);
		check(r.verdict == TCX_NEXT && !r.f[ETH_HLEN + 26] &&
			      !r.f[ETH_HLEN + 27],
		      "%d %02x%02x", r.verdict, r.f[ETH_HLEN + 26],
		      r.f[ETH_HLEN + 27]);
	}
	begin("[DNSL-05] CHECKSUM_COMPLETE is updated correctly");
	for_each_side(s) {
		for (int proto = 6; proto <= 17; proto += 11) {
			struct pkt p = { s->src, s->foreign, proto, 4900,
					 53,	 TH_SYN,     21 };
			__u8 frame[4096];
			size_t n = build(frame, &p);

			r = run_frame(skel->progs.lan_ingress, frame, n, lan, 0,
				      0, BPF_F_TEST_SKB_CHECKSUM_COMPLETE);
			check(!r.err && r.mark == MARK_HIJACK,
			      "%s proto %d: %s", s->name, proto,
			      strerror(-r.err));
		}
	}
}

static void test_fragments(void)
{
	static const __u8 dest[] = { IPPROTO_DSTOPTS, 0xff };
	struct result r;

	for_each_side(s) {
		const struct {
			const char *dst;
			__u16 port;
			int first, later;
			__u32 mark;
		} t[] = {
			{ s->foreign, 443, TCX_NEXT, TCX_NEXT, MARK_TPROXY },
			{ s->cn, 443, TCX_NEXT, TCX_NEXT, MARK_DIRECT },
			{ s->foreign, 3478, REDIRECT, TCX_DROP, 0 },
			{ s->gate, 9999, TCX_NEXT, TCX_NEXT, 0 },
		};

		begin("[FRAG-01] %s: later fragments are treated as the first one",
		      s->name);
		forget_flows();
		for (size_t i = 0; i < ARRAY_SIZE(t); i++) {
			struct pkt p = { s->src,       t[i].dst,
					 17,	       5000 + i,
					 t[i].port,    .size = 16,
					 .more = true, .fragment = true,
					 .id = 100 + i };

			r = from_lan(&p);
			check(r.verdict == t[i].first && r.mark == t[i].mark,
			      "%zu first: %d %u", i, r.verdict, r.mark);
			p.frag = 3;
			r = from_lan(&p);
			check(r.verdict == t[i].later && r.mark == t[i].mark,
			      "%zu middle: %d %u", i, r.verdict, r.mark);
			p.frag = 5;
			p.more = false;
			r = from_lan(&p);
			check(r.verdict == t[i].later && r.mark == t[i].mark,
			      "%zu last: %d %u", i, r.verdict, r.mark);
		}

		begin("[FRAG-02] %s: a later fragment without a first one is dropped, unless it is for this host",
		      s->name);
		{
			struct pkt p = { s->src,    s->foreign,
					 17,	    .size = 16,
					 .frag = 3, .fragment = true,
					 .id = 900 };

			r = from_lan(&p);
			check(r.verdict == TCX_DROP, "foreign: %d", r.verdict);
			p.dst = s->cn;
			r = from_lan(&p);
			check(r.verdict == TCX_DROP, "cn: %d", r.verdict);
			p.dst = s->gate;
			r = from_lan(&p);
			check(r.verdict == TCX_NEXT && !r.mark, "gate: %d",
			      r.verdict);
			p.dst = s->foreign;
			p.id = 100;
			r = from_lan(&p);
			check(r.verdict == TCX_NEXT && r.mark == MARK_TPROXY,
			      "known: %d", r.verdict);
			p.smac = mac2;
			r = from_lan(&p);
			check(r.verdict == TCX_DROP, "another sender: %d",
			      r.verdict);
		}
	}
	begin("[FRAG-03] v6: the ports are found after further extension headers in a first fragment");
	{
		struct pkt p = { "fd50::10",   "2001:4860:4860::8888",
				 17,	       5100,
				 443,	       .size = 16,
				 .more = true, .fragment = true,
				 .id = 1000,   .after = dest };

		r = from_lan(&p);
		check(r.verdict == TCX_NEXT && r.mark == MARK_TPROXY,
		      "first: %d %u", r.verdict, r.mark);
		p.frag = 4;
		p.more = false;
		p.after = NULL;
		p.proto = IPPROTO_DSTOPTS;
		r = from_lan(&p);
		check(r.verdict == TCX_NEXT && r.mark == MARK_TPROXY,
		      "last: %d %u", r.verdict, r.mark);
	}
	begin("[FRAG-04] a first fragment without the ports is dropped");
	r = from_lan(&(struct pkt){ "192.168.50.10", "8.8.8.8", 17, 1, 443,
				    .size = 16, .more = true, .id = 1100,
				    .cut = 22 });
	check(r.verdict == TCX_DROP, "v4: %d", r.verdict);
	r = from_lan(&(struct pkt){ "fd50::10", "2001:4860:4860::8888", 17, 1,
				    443, .size = 16, .more = true,
				    .fragment = true, .id = 1100, .cut = 50 });
	check(r.verdict == TCX_DROP, "v6: %d", r.verdict);
	begin("[FRAG-05] v6: an atomic fragment is treated as a whole packet");
	r = from_lan(&(struct pkt){ "fd50::10", "240e::148", 6, 5200, 443,
				    TH_SYN, .fragment = true, .id = 1200 });
	check(r.verdict == TCX_NEXT && r.mark == MARK_DIRECT, "%d %u",
	      r.verdict, r.mark);
}

static void test_headers(void)
{
	static const __u8 hop[] = { IPPROTO_HOPOPTS, 0xff };
	static const __u8 dest[] = { IPPROTO_DSTOPTS, 0xff };
	static const __u8 routing[] = { IPPROTO_ROUTING, 0xff };
	static const __u8 auth[] = { IPPROTO_AH, 0xff };
	static const __u8 many[] = { IPPROTO_HOPOPTS, IPPROTO_DSTOPTS,
				     IPPROTO_ROUTING, IPPROTO_AH,
				     IPPROTO_DSTOPTS, IPPROTO_DSTOPTS,
				     IPPROTO_DSTOPTS, 0xff };
	static const __u8 over[] = { IPPROTO_HOPOPTS, IPPROTO_DSTOPTS,
				     IPPROTO_DSTOPTS, IPPROTO_DSTOPTS,
				     IPPROTO_DSTOPTS, IPPROTO_DSTOPTS,
				     IPPROTO_DSTOPTS, IPPROTO_DSTOPTS,
				     IPPROTO_DSTOPTS, 0xff };
	static const __u8 *const chains[] = { hop, dest, routing, auth, many };
	struct result r;
	size_t i;

	begin("[HDR-01] v6: the transport header is found after extension headers");
	forget_flows();
	for (i = 0; i < ARRAY_SIZE(chains); i++) {
		struct pkt p = { "fd50::10",	     "240e::148", 17,
				 5300 + i,	     443,	  .size = 9,
				 .before = chains[i] };

		r = from_lan(&p);
		check(r.verdict == TCX_NEXT && r.mark == MARK_DIRECT,
		      "chain %zu: %d %u", i, r.verdict, r.mark);
		p.dst = "2001:4860:4860::8888";
		p.dport = 3478;
		r = from_lan(&p);
		check(r.verdict == REDIRECT, "chain %zu rejected: %d", i,
		      r.verdict);
		p.dport = 53;
		r = from_lan(&p);
		check(r.verdict == TCX_NEXT && r.mark == MARK_HIJACK,
		      "chain %zu query: %d %u", i, r.verdict, r.mark);
	}
	begin("[HDR-02] v6: a packet with more than eight extension headers, or a truncated one, is dropped");
	r = from_lan(&(struct pkt){ "fd50::10", "240e::148", 17, 1, 443,
				    .size = 9, .before = over });
	check(r.verdict == TCX_DROP, "nine: %d", r.verdict);
	r = from_lan(&(struct pkt){ "fd50::10", "240e::148", 17, 1, 443,
				    .size = 9, .before = dest, .cut = 44 });
	check(r.verdict == TCX_DROP, "truncated: %d", r.verdict);
	r = from_lan(&(struct pkt){ "fd50::10", "240e::148", 17, 1, 443,
				    .size = 9, .cut = 42 });
	check(r.verdict == TCX_DROP, "no ports: %d", r.verdict);
	begin("[HDR-03] v4: options are skipped; a packet with an IHL below 5 is dropped");
	r = from_lan(&(struct pkt){ "192.168.50.10", "220.181.38.148", 17, 5400,
				    443, .size = 9, .options = 10 });
	check(r.verdict == TCX_NEXT && r.mark == MARK_DIRECT, "%d %u",
	      r.verdict, r.mark);
	{
		struct pkt p = {
			"192.168.50.10", "220.181.38.148", 17, 5401, 443,
			.size = 9
		};
		__u8 f[4096];
		size_t n = build(f, &p);

		f[ETH_HLEN] = 0x44;
		r = run_frame(skel->progs.lan_ingress, f, n, lan, 0, 0, 0);
		check(r.verdict == TCX_DROP, "ihl 4: %d", r.verdict);
	}
	begin("[HDR-04] a frame with a VLAN tag in its data is dropped");
	r = from_lan(&(struct pkt){ "192.168.50.10", "8.8.8.8", 17, 1, 443,
				    .size = 30, .tag = 0x8100 });
	check(r.verdict == TCX_DROP, "802.1Q: %d", r.verdict);
	r = from_lan(&(struct pkt){ "fd50::10", "2001:4860:4860::8888", 17, 1,
				    443, .size = 30, .tag = 0x88a8 });
	check(r.verdict == TCX_DROP, "802.1ad: %d", r.verdict);
}

/* ---- STUN in the first datagram of a flow */

/* follows the type and the length */
#define COOKIE "\x21\x12\xa4\x42"
#define ID "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"

static struct result from_lan_gso(const struct pkt *p, __u16 gso_size,
				  __u16 udp_len)
{
	LIBBPF_OPTS(bpf_test_run_opts, o);
	struct __sk_buff in = { .ifindex = lan,
				.gso_size = gso_size,
				.gso_segs = 2 };
	struct __sk_buff out = {};
	struct result r = {};
	__u8 f[4096];
	size_t n = build(f, p);
	__be16 len = htons(udp_len);

	o.data_in = f;
	o.data_size_in = n;
	o.data_out = r.f;
	o.data_size_out = sizeof(r.f);
	o.ctx_in = &in;
	o.ctx_size_in = sizeof(in);
	o.ctx_out = &out;
	o.ctx_size_out = sizeof(out);
	memcpy(f + n - p->size - 4, &len, sizeof(len));
	r.err = bpf_prog_test_run_opts(bpf_program__fd(skel->progs.lan_ingress),
				       &o);
	r.verdict = (int)o.retval;
	r.mark = out.mark;
	return r;
}

/* Whether this packet to a CN address starts a flow that is classified as STUN,
 * which is rejected, or any other flow, which is sent direct.
 */
static void taken_for(bool stun, struct result r, const char *side,
		      const char *what)
{
	check(!r.err && r.verdict == (stun ? REDIRECT : TCX_NEXT) &&
		      r.mark == (stun ? 0 : MARK_DIRECT),
	      "%s, %s: %d %u", side, what, r.verdict, r.mark);
}

struct content {
	const char *what;
	__u16 size;
	__u8 data[1500];
};

static void test_stun_shapes(void)
{
	static const struct content stun[] = {
		{ "a Binding request without attributes", 20,
		  "\x00\x01\x00\x00" COOKIE ID },
		{ "a Binding request with attributes", 108,
		  "\x00\x01\x00\x58" COOKIE ID },
		{ "a Binding indication", 28, "\x00\x11\x00\x08" COOKIE ID },
		{ "a Binding success", 64, "\x01\x01\x00\x2c" COOKIE ID },
		{ "a Binding error", 40, "\x01\x11\x00\x14" COOKIE ID },
		{ "an Allocate request", 36, "\x00\x03\x00\x10" COOKIE ID },
		{ "a Send indication with 1440 bytes", 1476,
		  "\x00\x16\x05\xb0" COOKIE ID },
		{ "the highest message type", 20,
		  "\x3f\xff\x00\x00" COOKIE ID },
	};
	static const __u8 hop[] = { IPPROTO_HOPOPTS, IPPROTO_DSTOPTS, 0xff };

	for_each_side(s) {
		begin("[STUN-01] %s: a flow that starts with STUN matches proto(stun)",
		      s->name);
		forget_flows();
		for (size_t i = 0; i < ARRAY_SIZE(stun); i++) {
			struct pkt p = { s->src,
					 s->cn,
					 17,
					 5400 + i,
					 5000,
					 .size = stun[i].size,
					 .data = stun[i].data };
			struct result r;

			taken_for(true, from_lan(&p), s->name, stun[i].what);
			check(lan_flow(&p) && lan_flow(&p)->out == OUT_REJECT,
			      "%s, %s: not recorded as rejected", s->name,
			      stun[i].what);
			p.dst = s->foreign;
			r = from_lan(&p);
			check(r.verdict == TCX_NEXT && r.mark == MARK_TPROXY,
			      "%s, %s to elsewhere: %d %u", s->name,
			      stun[i].what, r.verdict, r.mark);
			p.dst = s->cn;
			p.sport += 100;
			p.options = s == sides ? 3 : 0;
			p.before = s == sides ? NULL : hop;
			taken_for(true, from_lan(&p), s->name,
				  "after options or extension headers");
		}
	}
}

static void test_stun_not(void)
{
	static const struct content others[] = {
		{ "the highest bit of the type", 20,
		  "\x80\x01\x00\x00" COOKIE ID },
		{ "the second bit of the type", 20,
		  "\x40\x01\x00\x00" COOKIE ID },
		{ "the first bit of the cookie", 20,
		  "\x00\x01\x00\x00\xa1\x12\xa4\x42" ID },
		{ "the last bit of the cookie", 20,
		  "\x00\x01\x00\x00\x21\x12\xa4\x43" ID },
		{ "the cookie in reverse byte order", 20,
		  "\x00\x01\x00\x00\x42\xa4\x12\x21" ID },
		{ "a length that is not a multiple of 4", 22,
		  "\x00\x01\x00\x02" COOKIE ID },
		{ "another such length", 21, "\x00\x01\x00\x01" COOKIE ID },
		{ "a length less than that of the datagram", 28,
		  "\x00\x01\x00\x04" COOKIE ID },
		{ "a length greater than that of the datagram", 28,
		  "\x00\x01\x00\x0c" COOKIE ID },
		{ "a length that includes the header", 28,
		  "\x00\x01\x00\x1c" COOKIE ID },
		{ "19 bytes", 19, "\x00\x01\x00\x00" COOKIE ID },
		{ "12 bytes", 12,
		  "\x00\x01\x00\x00" COOKIE "\x01\x02\x03\x04" },
		{ "8 bytes, a negative length", 8, "\x00\x01\xff\xf4" COOKIE },
		{ "4 bytes", 4, "\x00\x01\x00\x00" },
		{ "1 byte", 1, "" },
		{ "empty datagram", 0, "" },
		{ "a DNS query on another port", 29,
		  "\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07" },
		{ "TURN ChannelData", 24,
		  "\x40\x00\x00\x14" COOKIE ID "\x00\x01\x02\x03" },
		{ "a DTLS ClientHello", 160,
		  "\x16\xfe\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x93\x01" },
		{ "RTP", 172, "\x80\x6f\x00\x01" COOKIE ID },
		{ "a QUIC Initial", 1200, "\xc0\x00\x00\x00\x01\x08" ID },
		{ "a QUIC long header", 20, "\xc0\x00\x00\x00" COOKIE ID },
		{ "a QUIC short header", 20, "\x40\x00\x00\x00" COOKIE ID },
		{ "a WireGuard handshake", 148, "\x01\x00\x00\x00" COOKIE ID },
	};
	__u64 dropped = 0, now = 0;

	for (int i = 0; i < STAT_RELAY; i++)
		dropped += stats_read(bpf_map__fd(skel->maps.stats), -1, i);
	for_each_side(s) {
		begin("[STUN-02] %s: other datagrams do not match proto(stun)",
		      s->name);
		forget_flows();
		for (size_t i = 0; i < ARRAY_SIZE(others); i++) {
			struct pkt p = { s->src,
					 s->cn,
					 17,
					 5600 + i,
					 5000,
					 .size = others[i].size,
					 .data = others[i].data };

			taken_for(false, from_lan(&p), s->name, others[i].what);
		}
		{
			static const __u8 request[] =
				"\x00\x01\x00\x00" COOKIE ID;
			struct pkt p = { s->src, s->cn,	 6,  5700,
					 5000,	 TH_SYN, 20, .data = request };

			taken_for(false, from_lan(&p), s->name, "over TCP");
		}
	}
	for (int i = 0; i < STAT_RELAY; i++)
		now += stats_read(bpf_map__fd(skel->maps.stats), -1, i);
	check(now == dropped, "%llu were counted", now - dropped);
}

static void test_stun_in_pieces(void)
{
	static const __u8 large[1480] = "\x00\x01\x0b\xa4" COOKIE ID;
	static const __u8 small[108] = "\x00\x01\x00\x58" COOKIE ID;
	static const __u8 media[108] = "\x80\x6f\x00\x01\x02\x03\x04\x05";

	for_each_side(s) {
		struct pkt p = { s->src,       s->cn,
				 17,	       5800,
				 5000,	       .size = 1448,
				 .more = true, .fragment = true,
				 .id = 5800,   .data = large,
				 .whole = 3000 };
		struct result r;

		begin("[STUN-03] %s: a first fragment is matched by the length in the UDP header, the others follow it",
		      s->name);
		forget_flows();
		taken_for(true, from_lan(&p), s->name, "first fragment");
		p.data = NULL;
		p.frag = 182;
		r = from_lan(&p);
		check(r.verdict == TCX_DROP, "%s, second fragment: %d", s->name,
		      r.verdict);
		p.frag = 364;
		p.more = false;
		r = from_lan(&p);
		check(r.verdict == TCX_DROP, "%s, last fragment: %d", s->name,
		      r.verdict);
		p = (struct pkt){ s->src,	s->cn,
				  17,		5801,
				  5000,		.size = 0,
				  .more = true, .fragment = true,
				  .id = 5801,	.data = small,
				  .whole = 108 };
		taken_for(false, from_lan(&p), s->name,
			  "first fragment without any data");

		begin("[STUN-04] %s: GSO packet: matched by the first datagram",
		      s->name);
		p = (struct pkt){ s->src, s->cn,	17,	      5810,
				  5000,	  .size = 1448, .data = small };
		taken_for(true, from_lan_gso(&p, 108, 1456), s->name,
			  "request first");
		p.sport++;
		taken_for(true, from_lan_gso(&p, 108, 0), s->name,
			  "request first, more than 64 KiB");
		p.sport++;
		taken_for(false, from_lan_gso(&p, 104, 1456), s->name,
			  "segments shorter than the message length");
		p.sport++;
		p.data = media;
		taken_for(false, from_lan_gso(&p, 108, 1456), s->name,
			  "media first");
	}
}

static void test_stun_once(void)
{
	static const __u8 request[] = "\x00\x01\x00\x00" COOKIE ID;
	static const __u8 mac3[6] = { 2, 0, 0, 0, 0, 3 };
	__u32 now = seconds();

	for_each_side(s) {
		struct pkt stun = { s->src,	s->cn,		17, 5900, 5000,
				    .size = 20, .data = request };
		struct pkt other = { s->src, s->cn, 17, 5900, 5000, .size = 20 };
		struct flow old = { .noted.source = mac_id(mac1),
				    .noted.state = NOTED_STATE(0, now - 121),
				    .gen = 1,
				    .out = DIRECT };
		struct result r;

		begin("[STUN-05] %s: a flow keeps the type of its first datagram",
		      s->name);
		forget_flows();
		taken_for(true, from_lan(&stun), s->name, "STUN first");
		r = from_lan(&other);
		check(r.verdict != TCX_NEXT, "%s, then other data: %d", s->name,
		      r.verdict);
		stun.sport = 5901;
		other.sport = 5901;
		taken_for(false, from_lan(&other), s->name, "other data first");
		taken_for(false, from_lan(&stun), s->name, "then STUN");
		stun.smac = mac3;
		taken_for(true, from_lan(&stun), s->name,
			  "STUN from another sender");
		stun.smac = NULL;
		stun.sport = 5902;
		other.sport = 5902;
		put_flow(skel->maps.lan_flows, &stun, lan, old);
		taken_for(true, from_lan(&stun), s->name,
			  "STUN after 121 s without packets");
		old.out = OUT_REJECT;
		old.gen = 0;
		stun.sport = 5903;
		other.sport = 5903;
		put_flow(skel->maps.lan_flows, &other, lan, old);
		taken_for(false, from_lan(&other), s->name,
			  "other data after 121 s without packets");

		begin("[STUN-06] %s: without a proto(stun) rule, STUN is treated as other UDP",
		      s->name);
		skel->bss->cfg.stun_bits = 0;
		stun.sport = 5904;
		taken_for(false, from_lan(&stun), s->name, "STUN");
		skel->bss->cfg.stun_bits = B_STUN;
	}
}

static void test_stun_route(void)
{
	begin("[STUN-07] outbound of an address for STUN flows");
	for_each_side(s) {
		check(route_to(s->cn, 80, 0, true) == OUT_REJECT, "%s: CN",
		      s->name);
		check(route_to(s->foreign, 80, 0, true) == MAIN,
		      "%s: other address", s->name);
		check(route_to(s->foreign, 80, B_DOMAIN, true) == HK,
		      "%s: domain with its own rule", s->name);
		check(route_to(s->local, 80, 0, true) == OUT_LOCAL,
		      "%s: this host", s->name);
		skel->bss->cfg.stun_bits = 0;
		check(route_to(s->cn, 80, 0, true) == DIRECT,
		      "%s: CN, no proto(stun) rule", s->name);
		skel->bss->cfg.stun_bits = B_STUN;
	}
}

static void test_closing(void)
{
	struct pkt out = { "192.168.50.10", "8.8.8.8", 6, 5500, 80, TH_SYN };
	struct pkt in = { "8.8.8.8", "192.168.50.10", 6, 80,
			  5500,	     TH_FIN | TH_ACK };
	struct flow *f;

	begin("[LE-01] a connection of a LAN device ends after both FINs or a RST");
	forget_flows();
	from_lan(&out);
	f = lan_flow(&out);
	check(f && !NOTED_BITS(f->noted.state), "after the SYN");
	run(skel->progs.lan_egress, &in, lan);
	f = lan_flow(&out);
	check(f && NOTED_BITS(f->noted.state) == FLOW_FIN_REPLY,
	      "after the FIN of the peer");
	out.flags = TH_FIN | TH_ACK;
	from_lan(&out);
	f = lan_flow(&out);
	check(f && NOTED_BITS(f->noted.state) == (FLOW_OVER | FLOW_ANSWERED),
	      "after both FINs");
	out.flags = TH_SYN;
	from_lan(&out);
	f = lan_flow(&out);
	check(f && !NOTED_BITS(f->noted.state), "after a new SYN");
	in.flags = TH_RST;
	run(skel->progs.lan_egress, &in, lan);
	f = lan_flow(&out);
	check(f && NOTED_BITS(f->noted.state) == FLOW_OVER,
	      "after the RST of the peer");
	begin("[LE-02] packets to a LAN device are not matched");
	{
		struct pkt p = { "9.9.9.9", "192.168.50.10", 17, 53,
				 5501,	    .size = 20 };
		struct result r = run(skel->progs.lan_egress, &p, lan);
		__u8 f4[4096];
		size_t n = build(f4, &p);

		check(r.verdict == TCX_NEXT && r.n == n && !memcmp(r.f, f4, n),
		      "%d", r.verdict);
	}
}

static void test_uplinks(void)
{
	struct pkt p = { "10.99.0.2", "8.8.8.8", 17, 5600, 443, .size = 9 };
	struct result r;
	__u8 f[4096];
	size_t n = build(f, &p);

	begin("[UP-01] packets with the mark for a proxy are redirected to this host");
	r = run_frame(skel->progs.uplink_egress, f, n, uplink, 0, 0, 0);
	check(r.verdict == TCX_NEXT, "without the mark: %d", r.verdict);
	r = run_frame(skel->progs.uplink_egress, f, n, uplink, MARK_TPROXY, 0,
		      0);
	check(r.verdict == TCX_DROP, "interface without the setup: %d",
	      r.verdict);
	put(skel->maps.uplinks, &uplink, &(__u32){ UPLINK_ETHER });
	r = run_frame(skel->progs.uplink_egress, f, n, uplink, MARK_TPROXY, 0,
		      0);
	check(r.verdict == REDIRECT && r.n == n && r.f[12] == 8 &&
		      !memcmp(r.f + ETH_HLEN, f + ETH_HLEN, n - ETH_HLEN),
	      "interface with the setup: %d", r.verdict);
	begin("[UP-02] a packet of a LAN device with the mark of a proxy never leaves");
	r = run_frame(skel->progs.uplink_egress, f, n, uplink, MARK_TPROXY, lan,
		      0);
	check(r.verdict == TCX_DROP, "%d", r.verdict);
	begin("[UP-03] without proxies, marks have no effect");
	skel->bss->cfg.mark_tproxy = 0;
	r = run_frame(skel->progs.uplink_egress, f, n, uplink, 0, 0, 0);
	check(r.verdict == TCX_NEXT, "%d", r.verdict);
	skel->bss->cfg.mark_tproxy = MARK_TPROXY;
}

/* Set the interface of the outbound direct as the daemon does, 0 for none. */
static void leaves_by(__u32 ifindex)
{
	struct outbound o = { .gen = 1, .mark = MARK_EXIT };
	struct exit now = {};

	if (ifindex)
		now = (struct exit){ ifindex, ip("10.2.0.2"),
				     ip("2a07:b944::2:2") };
	put(skel->maps.outbounds, &(__u32){ DIRECT }, &o);
	put_data(skel->maps.exits, &(__u32){ DIRECT }, &now);
	put(skel->maps.exit_marks, &(__u32){ MARK_EXIT }, &(__u8){ DIRECT });
	skel->bss->cfg.exits = 1;
}

static void leaves_by_any(void)
{
	skel->bss->cfg.exits = 0;
	set_gen(DIRECT, 0, 1);
}

/* syn is sent from another address of this host */
static void leaves_by_address(const struct side *s, const struct pkt *syn)
{
	const char *addr = s == sides ? "10.2.0.2" : "2a07:b944::2:2";
	const struct ip from = ip(addr);
	const struct pkt rst = { addr, s->cn, 6, 7102, 443, TH_RST };
	struct result r;
	__u8 f[4096];
	size_t n;

	begin("[OIB-03] %s: packets of this host with the address of the interface leave only through it",
	      s->name);
	put(skel->maps.exit_addrs, &from, &(__u8){ DIRECT });
	for (int i = 0; i < 3; i++) {
		const __u32 by[] = { uplink, uplink + 1, 0 };

		leaves_by(by[i]);
		n = build(f, &rst);
		r = run_frame(skel->progs.uplink_egress, f, n, uplink, 0, 0, 0);
		check(r.verdict == (i ? TCX_DROP : TCX_NEXT) && r.n == n &&
			      !memcmp(r.f, f, n),
		      "leaves through %u: %d", by[i], r.verdict);
		r = run_frame(skel->progs.uplink_egress, f, n, lan, 0, 0, 0);
		check(r.verdict == TCX_NEXT, "to a LAN: %d", r.verdict);
		r = run_frame(skel->progs.uplink_egress, f, n, uplink, 0, lan,
			      0);
		check(r.verdict == TCX_NEXT, "from a LAN: %d", r.verdict);
		n = build(f, syn);
		r = run_frame(skel->progs.uplink_egress, f, n, uplink, 0, 0, 0);
		check(r.verdict == TCX_NEXT, "another address: %d", r.verdict);
	}
	leaves_by_any();
	n = build(f, &rst);
	r = run_frame(skel->progs.uplink_egress, f, n, uplink, 0, 0, 0);
	check(r.verdict == TCX_NEXT,
	      "address after the outbound is removed: %d", r.verdict);
	bpf_map__delete_elem(skel->maps.exit_addrs, &from, sizeof(from), 0);
}

static void test_exits(void)
{
	struct result r;
	__u8 f[4096];
	size_t n;

	for_each_side(s) {
		struct pkt p = { s->src,       s->cn,
				 17,	       7100,
				 443,	       .size = 16,
				 .more = true, .fragment = true,
				 .id = 7100 };
		struct pkt syn = { s->src, s->cn, 6, 7101, 443, TH_SYN };

		begin("[OIB-01] %s: packets of a LAN device to an outbound with an interface have the mark of the outbound",
		      s->name);
		for (int up = 1; up >= 0; up--) {
			forget_flows();
			leaves_by(up ? uplink : 0);
			p.frag = 0;
			p.more = true;
			r = from_lan(&p);
			check(r.verdict == TCX_NEXT && r.mark == MARK_EXIT,
			      "up %d, first fragment: %d %u", up, r.verdict,
			      r.mark);
			p.frag = 3;
			p.more = false;
			r = from_lan(&p);
			check(r.verdict == TCX_NEXT && r.mark == MARK_EXIT,
			      "up %d, last fragment: %d %u", up, r.verdict,
			      r.mark);
			for (int i = 0; i < 2; i++) {
				r = from_lan(&syn);
				check(r.verdict == TCX_NEXT &&
					      r.mark == MARK_EXIT,
				      "up %d, tcp %d: %d %u", up, i, r.verdict,
				      r.mark);
				syn.flags = TH_ACK;
			}
			syn.flags = TH_SYN;
		}
		leaves_by_any();
		forget_flows();
		r = from_lan(&syn);
		check(r.verdict == TCX_NEXT && r.mark == MARK_DIRECT,
		      "without an interface: %d %u", r.verdict, r.mark);

		begin("[OIB-02] %s: packets of a LAN device with that mark leave only through that interface",
		      s->name);
		put(skel->maps.uplinks, &uplink, &(__u32){ UPLINK_ETHER });
		n = build(f, &syn);
		for (int i = 0; i < 3; i++) {
			const __u32 by[] = { uplink, uplink + 1, 0 };

			leaves_by(by[i]);
			r = run_frame(skel->progs.uplink_egress, f, n, uplink,
				      MARK_EXIT, lan, 0);
			check(r.verdict == (i ? TCX_DROP : TCX_NEXT) &&
				      r.n == n && !memcmp(r.f, f, n),
			      "leaves through %u: %d", by[i], r.verdict);
			r = run_frame(skel->progs.uplink_egress, f, n, uplink,
				      0, lan, 0);
			check(r.verdict == TCX_NEXT, "without the mark: %d",
			      r.verdict);
			r = run_frame(skel->progs.uplink_egress, f, n, uplink,
				      MARK_EXIT, 0, 0);
			check(r.verdict == TCX_NEXT,
			      "packet encapsulated by the tunnel: %d",
			      r.verdict);
		}
		leaves_by_any();
		r = run_frame(skel->progs.uplink_egress, f, n, uplink,
			      MARK_EXIT, lan, 0);
		check(r.verdict == TCX_NEXT,
		      "mark after the outbound is removed: %d", r.verdict);
		leaves_by_address(s, &syn);
	}
	forget_flows();
}

static void test_kept_blocked(void)
{
	static const __u8 hop[] = { IPPROTO_HOPOPTS, 0xff };
	const struct {
		const char *what;
		struct pkt p;
		int want;
	} t[] = {
		{ "v4 SYN", { "10.99.0.2", "8.8.8.8", 6, 1, 80, TH_SYN }, 0 },
		{ "v6 SYN",
		  { "fd99::2", "2001:4860:4860::8888", 6, 1, 80, TH_SYN },
		  0 },
		{ "v4 SYN+ACK",
		  { "10.99.0.2", "8.8.8.8", 6, 80, 1, TH_SYN | TH_ACK },
		  1 },
		{ "v6 ACK",
		  { "fd99::2", "2001:4860:4860::8888", 6, 80, 1, TH_ACK },
		  1 },
		{ "v4 UDP",
		  { "10.99.0.2", "8.8.8.8", 17, 1, 53, .size = 9 },
		  0 },
		{ "v6 UDP",
		  { "fd99::2", "2001:4860:4860::8888", 17, 1, 53, .size = 9 },
		  0 },
		{ "DHCP",
		  { "0.0.0.0", "255.255.255.255", 17, 68, 67, .size = 9 },
		  1 },
		{ "DHCPv6",
		  { "fe80::1", "ff02::1:2", 17, 546, 547, .size = 9 },
		  1 },
		{ "UDP to 67",
		  { "10.99.0.2", "8.8.8.8", 17, 1, 67, .size = 9 },
		  0 },
		{ "UDP from 68",
		  { "10.99.0.2", "8.8.8.8", 17, 68, 53, .size = 9 },
		  0 },
		{ "v4 ICMP", { "10.99.0.2", "8.8.8.8", 1 }, 1 },
		{ "v6 ICMP", { "fd99::2", "2001:4860:4860::8888", 58 }, 1 },
		{ "GRE", { "10.99.0.2", "8.8.8.8", 47 }, 0 },
		{ "v6 UDP after an extension header",
		  { "fd99::2", "2001:4860:4860::8888", 17, 1, 443, .size = 9,
		    .before = hop },
		  0 },
		{ "v6 SYN after an extension header",
		  { "fd99::2", "2001:4860:4860::8888", 6, 1, 443, TH_SYN,
		    .before = hop },
		  0 },
		{ "v6 MLD after an extension header",
		  { "fe80::1", "ff02::16", 58, .before = hop },
		  1 },
		{ "v4 first fragment",
		  { "10.99.0.2", "8.8.8.8", 17, 1, 443, .size = 16,
		    .more = true },
		  0 },
		{ "v4 later fragment",
		  { "10.99.0.2", "8.8.8.8", 17, .size = 16, .frag = 3 },
		  0 },
	};
	struct result r;
	size_t i;

	begin("[READY-01] before the programs are attached, outgoing connections are dropped");
	for (i = 0; i < ARRAY_SIZE(t); i++) {
		r = run(not_ready->progs.not_ready, &t[i].p, uplink);
		check(!r.err && r.verdict == t[i].want, "%s: %d", t[i].what,
		      r.verdict);
	}
	r = run(not_ready->progs.not_ready,
		&(struct pkt){ "127.0.0.1", "127.0.0.1", 6, 1, 80, TH_SYN }, 1);
	check(r.verdict == 1, "within this host: %d", r.verdict);
}

/* ---- socket lookup for proxies */

static int listener(int type, __u16 port, __u64 *cookie)
{
	struct sockaddr_in6 a = { .sin6_family = AF_INET6,
				  .sin6_port = htons(port) };
	int fd = socket(AF_INET6, type, 0), on = 1;
	socklen_t len = sizeof(*cookie);

	if (fd < 0 ||
	    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) ||
	    setsockopt(fd, IPPROTO_IPV6, IPV6_TRANSPARENT, &on, sizeof(on)) ||
	    bind(fd, (struct sockaddr *)&a, sizeof(a)) ||
	    (!(type & SOCK_DGRAM) && listen(fd, 8)) ||
	    getsockopt(fd, SOL_SOCKET, SO_COOKIE, cookie, &len))
		die("socket: %s", strerror(errno));
	return fd;
}

/* BPF_PROG_TEST_RUN does not support setting the ingress interface of a lookup,
 * so this only covers packets from the uplink.
 */
static int look(__u8 proto, const char *src, __u16 sport, const char *dst,
		__u16 dport, __u64 *cookie)
{
	struct ip s = ip(src), d = ip(dst);
	bool v6 = strchr(src, ':');
	struct bpf_sk_lookup c = { .family = v6 ? AF_INET6 : AF_INET,
				   .protocol = proto,
				   .remote_port = htons(sport),
				   .local_port = dport };
	LIBBPF_OPTS(bpf_test_run_opts, o, .ctx_in = &c,
		    .ctx_size_in = sizeof(c), .ctx_out = &c,
		    .ctx_size_out = sizeof(c));

	if (v6) {
		memcpy(c.remote_ip6, &s, 16);
		memcpy(c.local_ip6, &d, 16);
	} else {
		c.remote_ip4 = (__force __u32)s.a[3];
		c.local_ip4 = (__force __u32)d.a[3];
	}
	if (bpf_prog_test_run_opts(bpf_program__fd(skel->progs.proxy_sk_lookup),
				   &o))
		return -errno;
	*cookie = c.cookie;
	return o.retval;
}

static struct sockaddr_in6 name_of(const char *addr, __u16 port, socklen_t *len)
{
	struct sockaddr_in6 a = { .sin6_family = AF_INET6,
				  .sin6_port = htons(port) };
	struct sockaddr_in a4 = { .sin_family = AF_INET,
				  .sin_port = htons(port) };

	*len = sizeof(a);
	if (inet_pton(AF_INET6, addr, &a.sin6_addr) == 1)
		return a;
	*len = sizeof(a4);
	inet_pton(AF_INET, addr, &a4.sin_addr);
	memcpy(&a, &a4, sizeof(a4));
	return a;
}

/* Send p from this host with the mark of the proxy, or as a LAN device. Returns
 * the index of the socket that received it, or -1.
 */
static int arrives(const struct pkt *p, bool as_lan, const int *fds, int nfds)
{
	struct sockaddr_ll ll = { .sll_family = AF_PACKET,
				  .sll_ifindex = if_nametoindex("lan1"),
				  .sll_halen = 6 };
	struct sockaddr_in6 from, to;
	int fd, i, got = -1, c, on = 1;
	socklen_t len;
	__u8 f[4096];
	size_t n;

	if (as_lan) {
		n = build(f, p);
		fd = socket(AF_PACKET, SOCK_RAW, 0);
		if (fd < 0 ||
		    sendto(fd, f, n, 0, (struct sockaddr *)&ll, sizeof(ll)) < 0)
			die("lan1: %s", strerror(errno));
	} else {
		from = name_of(p->src, p->sport, &len);
		to = name_of(p->dst, p->dport, &len);
		fd = socket(from.sin6_family,
			    (p->proto == 6 ? SOCK_STREAM : SOCK_DGRAM) |
				    SOCK_NONBLOCK,
			    0);
		if (setsockopt(fd, SOL_SOCKET, SO_MARK, &on, sizeof(on)) ||
		    bind(fd, (struct sockaddr *)&from, len))
			die("%s:%u: %s", p->src, p->sport, strerror(errno));
		/* a response is not required */
		(void)connect(fd, (struct sockaddr *)&to, len);
		if (p->proto == 17)
			send(fd, "q", 1, 0);
	}
	usleep(50000);
	for (i = 0; i < nfds; i++) {
		if (i & 1) {
			if (recv(fds[i], f, sizeof(f), MSG_DONTWAIT) >= 0)
				got = i;
			continue;
		}
		c = accept4(fds[i], NULL, NULL, SOCK_NONBLOCK);
		if (c >= 0) {
			got = i;
			close(c);
		}
	}
	close(fd);
	return got;
}

static struct syn announced;
static int nannounced;

static int on_announced(void *ctx, void *data, size_t size)
{
	(void)ctx;
	(void)size;
	memcpy(&announced, data, sizeof(announced));
	nannounced++;
	return 0;
}

static struct result announces(struct ring_buffer *ring, const struct pkt *p,
			       __u32 mark)
{
	__u8 f[4096];
	size_t n = build(f, p);
	struct result r;

	ring_buffer__consume(ring);
	nannounced = 0;
	r = run_frame(skel->progs.lan_ingress, f, n, lan, mark, 0, 0);
	ring_buffer__consume(ring);
	return r;
}

static void not_announced(struct ring_buffer *ring, const char *what,
			  const struct pkt *p)
{
	struct result r = announces(ring, p, 0);

	check(r.verdict == TCX_NEXT && !nannounced, "%s: %d, %d announced",
	      what, r.verdict, nannounced);
}

static void test_waiting(const struct side *s, struct ring_buffer *ring)
{
	struct pkt syn = { s->src, s->foreign, 6, 4300, 443, TH_SYN };
	struct pkt ack = { s->src, s->foreign, 6, 4300, 443, TH_ACK };
	struct flow_key key = key_of(&syn, lan);
	__u8 f[4096];
	size_t n = build(f, &syn);
	struct result r;
	struct flow *flow;

	begin("[HS-14] %s: a SYN to a proxy that connects to its server first is passed to the daemon",
	      s->name);
	r = announces(ring, &syn, 0);
	check(r.verdict == TCX_DROP && nannounced == 1, "%d, %d announced",
	      r.verdict, nannounced);
	check(!memcmp(&announced.from.ip, &key.saddr, 16) &&
		      !memcmp(&announced.to.ip, &key.daddr, 16) &&
		      announced.from.port == key.sport &&
		      announced.to.port == key.dport && announced.port == 3000,
	      "addresses");
	check(announced.ifindex == lan && !announced.bound &&
		      announced.mark == MARK_TPROXY &&
		      announced.len == n - ETH_HLEN &&
		      announced.l4 == announced.len - sizeof(struct tcphdr) &&
		      !memcmp(announced.eth, f, ETH_HLEN) &&
		      !memcmp(announced.packet, f + ETH_HLEN, announced.len),
	      "packet of %u bytes", announced.len);
	announces(ring, &syn, 0);
	check(nannounced == 1, "retransmitted: %d announced", nannounced);
	r = announces(ring, &syn, MARK_TPROXY);
	flow = lan_flow(&syn);
	check(r.verdict == TCX_NEXT && r.mark == MARK_TPROXY && !nannounced,
	      "sent again by the daemon: %d %u", r.verdict, r.mark);
	check(flow && !(NOTED_BITS(flow->noted.state) & FLOW_ANSWERED),
	      "the device has only sent a SYN");
	not_announced(ring, "further packets", &ack);

	begin("[HS-15] %s: other packets are not passed to the daemon",
	      s->name);
	syn.dst = s->cn;
	not_announced(ring, "direct", &syn);
	syn.dst = s->foreign;
	syn.dmac = mac2;
	syn.sport++;
	not_announced(ring, "for another host on the link", &syn);
	syn.dmac = NULL;
	syn.size = 100;
	not_announced(ring, "SYN with data", &syn);
	syn.size = 0;
	bpf_map_delete_elem(bpf_map__fd(skel->maps.proxy_socks),
			    &(__u32){ MAIN * 2 });
	not_announced(ring, "the proxy is not running", &syn);
}

static void test_announced(void)
{
	struct outbound o = { .port = 3000, .announced = 1, .gen = 1 };
	struct pkt syn = { "192.168.50.10", "8.8.8.8", 6, 4300, 443, TH_SYN };
	struct ring_buffer *ring = ring_buffer__new(
		bpf_map__fd(skel->maps.syns), on_announced, NULL, NULL);
	struct result r;
	__u64 cookie;
	__u8 f[4096];
	size_t n;
	int fd;

	if (!ring)
		die("ring buffer: %s", strerror(errno));
	fd = listener(SOCK_STREAM, 3000, &cookie);
	put(skel->maps.outbounds, &(__u32){ MAIN }, &o);
	for_each_side(s) {
		forget_flows();
		put(skel->maps.proxy_socks, &(__u32){ MAIN * 2 },
		    &(__u64){ fd });
		test_waiting(s, ring);
	}

	begin("[HS-16] a SYN sent again by the daemon is redirected to the ingress of its interface");
	n = build(f, &syn);
	put(skel->maps.uplinks, &lan, &(__u32){ UPLINK_ETHER });
	r = run_frame(skel->progs.uplink_egress, f, n, lan, MARK_TPROXY, 0, 0);
	check(r.verdict == REDIRECT && r.n == n && !memcmp(r.f, f, n),
	      "unchanged: %d", r.verdict);
	bpf_map_delete_elem(bpf_map__fd(skel->maps.uplinks), &lan);
	set_gen(MAIN, 3000, 1);
	close(fd);
	ring_buffer__free(ring);
	forget_flows();
}

static void test_delivered(void)
{
	int fds[4], r, i, ns = open("/proc/self/ns/net", O_RDONLY);
	struct bpf_link *lookup =
		bpf_program__attach_netns(skel->progs.proxy_sk_lookup, ns);
	struct bpf_link *in =
		bpf_program__attach_tcx(skel->progs.lan_ingress, lan, NULL);
	__u64 want[2][2], got;

	if (!lookup || !in)
		die("attach: %s", strerror(errno));
	sh("ip rule add fwmark 1 lookup 100; ip -6 rule add fwmark 1 lookup 100;"
	   "ip route add local default dev lo table 100;"
	   "ip -6 route add local default dev lo table 100");
	for (i = 0; i < 4; i++) {
		fds[i] = listener((i & 1 ? SOCK_DGRAM : SOCK_STREAM) |
					  SOCK_NONBLOCK,
				  3000 + i / 2, &want[i / 2][i & 1]);
		put(skel->maps.proxy_socks, &(__u32){ i }, &(__u64){ fds[i] });
	}
	for_each_side(s) {
		begin("[SKL-01] %s: a flow for a proxy is delivered to its registered socket",
		      s->name);
		forget_flows();
		for (i = 0; i < 4; i++) {
			struct pkt p = { s->local, s->foreign, i & 1 ? 17 : 6,
					 6000 + i, 443,	       .size = 1 };
			struct flow f = { .noted.state =
						  NOTED_STATE(0, seconds()),
					  .gen = 1,
					  .out = i / 2 };

			put_flow(skel->maps.host_flows, &p, 0, f);
			r = arrives(&p, false, fds, 4);
			check(r == i, "this host, %d: %d", i, r);
			p.sport += 10;
			p.dport = RELAY;
			put_flow(skel->maps.host_flows, &p, 0, f);
			r = arrives(&p, false, fds, 4);
			check(r == i, "port number of the relay, %d: %d", i, r);
			p.sport += 10;
			p.dport = 3000;
			put_flow(skel->maps.host_flows, &p, 0, f);
			r = arrives(&p, false, fds, 4);
			check(r == i, "port number of a proxy, %d: %d", i, r);
		}
		r = arrives(&(struct pkt){ s->src, s->foreign, 17, 6100, 443,
					   .size = 1 },
			    true, fds, 4);
		check(r == 1, "LAN device: %d", r);
		r = arrives(&(struct pkt){ s->src, s->foreign, 17, 6101, 443,
					   .size = 1, .smac = mac2 },
			    true, fds, 4);
		check(r == 3, "other LAN device: %d", r);

		for (i = 0; i < 4; i += 2) {
			struct pkt p = { s->local, s->foreign, 6, 6200 + i,
					 443 };
			struct flow f = { .noted.state =
						  NOTED_STATE(0, seconds()),
					  .gen = 1,
					  .out = i / 2 };

			put_flow(skel->maps.host_flows, &p, 0, f);
			r = look(p.proto, p.src, p.sport, p.dst, p.dport, &got);
			check(r == SK_PASS && got == want[i / 2][0],
			      "this host, bound to an interface, %d: %d", i, r);
		}

		begin("[SKL-02] %s: packets without a flow are dropped, those that are not ours are passed",
		      s->name);
		for (i = 6; i <= 17; i += 11) {
			struct pkt p = { s->local, s->foreign, i,
					 7000,	   443,	       .size = 1 };
			struct flow f = { .noted.state =
						  NOTED_STATE(0, seconds()),
					  .gen = 9,
					  .out = MAIN };

			r = arrives(&p, false, fds, 4);
			check(r < 0, "proto %d of this host: %d", i, r);
			p.sport++;
			put_flow(skel->maps.host_flows, &p, 0, f);
			r = arrives(&p, false, fds, 4);
			check(r < 0, "proto %d for a removed outbound: %d", i,
			      r);
			f.gen = 0;
			f.out = OUT_REJECT;
			p.sport++;
			put_flow(skel->maps.host_flows, &p, 0, f);
			r = arrives(&p, false, fds, 4);
			check(r < 0, "proto %d, rejected: %d", i, r);
			r = look(i, s->src, 7000, s->foreign, 443, &got);
			check(r == SK_PASS && !got,
			      "proto %d on another interface: %d", i, r);
			r = look(i, s->local, 7000, s->foreign, 443, &got);
			check(r == SK_DROP,
			      "proto %d of this host on another interface: %d",
			      i, r);
		}

		begin("[SKL-03] %s: the relay receives only redirected packets",
		      s->name);
		for (i = 6; i <= 17; i += 11) {
			struct pkt p = { s->src, s->gate, i,
					 7100,	 RELAY,	  .size = 1 };
			struct flow nat = {};
			__u64 cookie;
			int fd[2];

			fd[0] = listener(SOCK_STREAM | SOCK_NONBLOCK, RELAY,
					 &cookie);
			fd[1] = listener(SOCK_DGRAM | SOCK_NONBLOCK, RELAY,
					 &cookie);
			r = look(i, s->src, 7100, s->gate, RELAY, &got);
			check(r == SK_DROP, "proto %d, from the internet: %d",
			      i, r);
			if (i == 17) {
				r = arrives(&p, true, fd, 2);
				check(r < 0, "not redirected: %d", r);
				put_flow(skel->maps.dns_nat, &p, lan, nat);
				r = arrives(&p, true, fd, 2);
				check(r == 1, "redirected: %d", r);
			}
			close(fd[0]);
			close(fd[1]);
		}

		begin("[SKL-04] %s: the port of a proxy only accepts flows",
		      s->name);
		r = look(6, s->local, 7200, s->local, 3000, &got);
		check(r == SK_DROP, "this host: %d", r);
		r = look(17, s->local, 7200, s->local, 3000, &got);
		check(r == SK_DROP, "this host, UDP: %d", r);
		r = look(6, s == sides ? "99.99.99.2" : "2a00:99::2", 7200,
			 s->local, 3000, &got);
		check(r == SK_DROP, "the internet: %d", r);
		r = arrives(&(struct pkt){ s->src, s->gate, 17, 7201, 3000,
					   .size = 1 },
			    true, fds, 4);
		check(r < 0, "LAN device: %d", r);
	}
	begin("[SKL-05] without the socket of the proxy, its packets are not delivered to another one");
	{
		struct pkt p = { "192.168.50.10", "8.8.8.8", 17, 7300, 443,
				 .size = 1 };
		__u64 other;
		int two[2];

		for (i = 0; i < 4; i++)
			close(fds[i]);
		two[0] = listener(SOCK_STREAM | SOCK_NONBLOCK, 3000, &other);
		two[1] = listener(SOCK_DGRAM | SOCK_NONBLOCK, 3000, &other);
		r = arrives(&p, true, two, 2);
		check(r < 0, "another socket on the port, LAN device: %d", r);
		r = look(6, "10.99.0.2", 7301, "10.99.0.2", 3000, &got);
		check(r == SK_DROP && !got, "tcp to the port: %d", r);
		close(two[0]);
		close(two[1]);
	}
	bpf_link__destroy(lookup);
	bpf_link__destroy(in);
	close(ns);
}

/* ---- malformed packets and concurrent policy changes */

static __u32 seed = 1;

static __u32 rnd(void)
{
	seed ^= seed << 13;
	seed ^= seed >> 17;
	return seed ^= seed << 5;
}

static void test_random_frames(void)
{
	static const __u8 next[] = { 0, 6, 17, 43, 44, 51, 58, 60, 135 };
	int i, j, bad = 0;
	struct result r;
	__u8 f[512];
	size_t n;

	begin("[FUZZ-01] frames with random headers are marked, answered or dropped, never passed as matched without a mark");
	forget_flows();
	for (i = 0; i < 60000 && bad < 5; i++) {
		struct pkt p = { i & 1 ? "192.168.50.10" : "fd50::10",
				 i & 1 ? "8.8.8.8" : "2001:4860:4860::8888",
				 rnd() & 1 ? 6 : 17,
				 rnd(),
				 rnd() & 3 ? rnd() : 53,
				 rnd() & 0x3f,
				 rnd() % 64 };
		__u8 *l4, proto;
		bool whole, icmp;

		n = build(f, &p);
		for (j = rnd() % 4; j; j--)
			f[ETH_HLEN + rnd() % (i & 1 ? 12 : 8)] = rnd();
		if (!(i & 1) && rnd() & 1)
			f[ETH_HLEN + 6] = next[rnd() % sizeof(next)];
		if (rnd() & 1)
			n = ETH_HLEN + (i & 1 ? 20 : 40) +
			    rnd() % (n - ETH_HLEN - (i & 1 ? 20 : 40) + 1);
		r = run_frame(skel->progs.lan_ingress, f, n, lan, 0, 0, 0);
		if (r.err)
			continue;
		l4 = f + ETH_HLEN + ((f[ETH_HLEN] & 15) * 4);
		proto = i & 1 ? f[ETH_HLEN + 9] : f[ETH_HLEN + 6];
		whole = n >= (size_t)(l4 - f) + 4;
		icmp = proto != 6 && proto != 17;
		if (r.verdict != TCX_NEXT && r.verdict != TCX_DROP &&
		    r.verdict != REDIRECT)
			bad += !check(false, "%d: verdict %d", i, r.verdict);
		if (r.verdict == TCX_NEXT && !r.mark && !icmp && whole)
			bad += !check(false, "%d: proto %u passed unmarked", i,
				      proto);
	}
	check(i == 60000, "stopped after %d", i);
}

static atomic_bool stop;

static void *change(void *ring)
{
	__u32 gen = 1;

	while (!stop) {
		ring_buffer__consume(ring);
		gen++;
		set_gen(MAIN, 3000, gen);
		set_gen(HK, gen & 1 ? 3001 : 0, gen);
		lan_answered(mac1, "8.8.8.8", gen & 2 ? B_DOMAIN : 0);
	}
	return NULL;
}

/* A packet whose flow has changed its outbound is dropped while the ring buffer
 * is full.
 */
static void *send_packets(void *arg)
{
	long wrong = 0;
	int i, id = (long)arg;

	for (i = 0; i < 20000; i++) {
		struct pkt p = { "192.168.50.10",
				 i & 1 ? "8.8.8.8" : "220.181.38.148",
				 i & 2 ? 6 : 17,
				 10000 + id * 1000 + i % 500,
				 443,
				 TH_SYN,
				 5 };
		struct result r = from_lan(&p);

		if (i & 1 && r.verdict == TCX_DROP)
			continue;
		if (r.verdict != TCX_NEXT ||
		    (i & 1 ? r.mark != MARK_TPROXY && r.mark != MARK_DIRECT :
			     r.mark != MARK_DIRECT))
			wrong++;
	}
	return (void *)wrong;
}

static void test_races(void)
{
	struct ring_buffer *ring = ring_buffer__new(
		bpf_map__fd(skel->maps.moved_flows), on_moved, NULL, NULL);
	pthread_t changer, senders[4];
	void *wrong;
	long i;

	if (!ring)
		die("ring buffer: %s", strerror(errno));
	begin("[RACE-01] concurrent updates of outbounds and records: each packet gets a consistent decision");
	forget_flows();
	pthread_create(&changer, NULL, change, ring);
	for (i = 0; i < 4; i++)
		pthread_create(&senders[i], NULL, send_packets, (void *)i);
	for (i = 0; i < 4; i++) {
		pthread_join(senders[i], &wrong);
		check(!wrong, "sender %ld: %ld wrong packets", i, (long)wrong);
	}
	stop = true;
	pthread_join(changer, NULL);
	ring_buffer__free(ring);
	set_gen(MAIN, 3000, 1);
	set_gen(HK, 3001, 1);
	forget_domains();
}

/* Two LAN devices are rejected on the same CPU, and the packet of one arrives
 * while the response to the other is being built. Quoting the wrong packet
 * would disclose it to the other device.
 */
#define INTRUDER_PRIO 10

struct refused_sender {
	char letter;
	__u16 port;
	bool urgent;
	int answers;
	int wrong;
};

static void *be_refused(void *arg)
{
	const struct timespec pause = { .tv_nsec = 20000 };
	struct sched_param param = { .sched_priority = INTRUDER_PRIO };
	struct refused_sender *s = arg;
	__u8 data[1100], f[4096];
	struct pkt p = { "192.168.50.10",      "8.8.8.8",   17, s->port, 3478,
			 .size = sizeof(data), .data = data };
	const size_t head = ETH_HLEN + 20 + 8;
	struct result r;
	cpu_set_t cpu;
	int i;

	memset(data, s->letter, sizeof(data));
	memset(&cpu, 0, sizeof(cpu));
	CPU_SET(0, &cpu);
	pthread_setaffinity_np(pthread_self(), sizeof(cpu), &cpu);
	if (s->urgent)
		pthread_setschedparam(pthread_self(), SCHED_FIFO, &param);
	for (i = 0; i < 20000 && !stop; i++) {
		p.sport = s->port + i;
		build(f, &p);
		r = from_lan(&p);
		if (r.verdict == REDIRECT) {
			s->answers++;
			s->wrong +=
				r.n <= head ||
				memcmp(r.f + head, f + ETH_HLEN, r.n - head);
		}
		if (s->urgent)
			nanosleep(&pause, NULL);
	}
	return NULL;
}

static void test_interrupted(void)
{
	struct refused_sender senders[] = {
		{ .letter = 'a', .port = 10000 },
		{ .letter = 'b', .port = 40000, .urgent = true },
	};
	pthread_t threads[2];
	int i;

	begin("[RACE-02] an ICMP error interrupted by another one on the same CPU quotes its own packet or is not sent");
	forget_flows();
	stop = false;
	for (i = 0; i < 2; i++)
		pthread_create(&threads[i], NULL, be_refused, &senders[i]);
	pthread_join(threads[0], NULL);
	stop = true;
	pthread_join(threads[1], NULL);
	for (i = 0; i < 2; i++) {
		check(senders[i].answers > 0, "%c: no response",
		      senders[i].letter);
		check(!senders[i].wrong, "%c: %d of %d responses are wrong",
		      senders[i].letter, senders[i].wrong, senders[i].answers);
	}
	forget_flows();
}

/* ---- counters */

static __u64 before[STAT_MAX];

/* Check that since the last call only this counter increased, by n. */
static void raised(const char *what, __u32 which, __u64 n)
{
	int fd = bpf_map__fd(skel->maps.stats);
	__u64 value;
	__u32 i;

	for (i = 0; i < STAT_RELAY; i++) {
		value = stats_read(fd, -1, i);
		check(value - before[i] == (i == which ? n : 0),
		      "%s: counter %u increased by %llu", what, i,
		      value - before[i]);
		before[i] = value;
	}
}

static int nseen;

static int on_seen(void *ctx, void *data, size_t size)
{
	(void)ctx;
	(void)data;
	(void)size;
	nseen++;
	return 0;
}

static void full_table(void)
{
	static const char *const dirs[] = { CGROUP "/stat-01.slice",
					    CGROUP "/stat-01.slice/a" };
	struct unit_name unit = { "stat-01.slice" };
	struct bpf_link *made = bpf_program__attach(skel->progs.cgroup_mkdir);
	__u32 i;

	if (!made)
		die("attach: %s", strerror(errno));
	put(skel->maps.by_unit, &unit, &(__u64){ 1 });
	for (i = 0; i < 2; i++) {
		if (mkdir(dirs[i], 0700))
			die("%s: %s", dirs[i], strerror(errno));
		raised(dirs[i], STAT_INSERT_FAILED, i);
	}
	bpf_link__destroy(made);
	rmdir(dirs[1]);
	rmdir(dirs[0]);
}

static void test_counted(void)
{
	struct pkt udp = {
		"192.168.50.10", "8.8.8.8", 17, 8100, 443, .size = 1
	};
	struct pkt frag = { "192.168.50.10", "8.8.8.8", 17,
			    .size = 16,	     .frag = 3, .id = 8100 };
	struct pkt query = { "192.168.50.10", "8.8.8.8",    17,	       8101, 53,
			     .size = 16,      .more = true, .id = 8101 };
	struct dev_addrs none = {}, had = { ip("192.168.50.1"), ip("fd50::1") };
	struct ring_buffer *ring = ring_buffer__new(
		bpf_map__fd(skel->maps.flow_events), on_seen, NULL, NULL);
	int i, sent = EVENT_RING / sizeof(struct flow_event) + 100;
	__u64 cookie;
	__u8 f[4096];
	size_t n;

	if (!ring)
		die("ring buffer: %s", strerror(errno));
	begin("[STAT-01] each drop reason increments its own counter, accepted packets none");
	forget_flows();
	ring_buffer__consume(ring);
	for (i = 0; i < STAT_RELAY; i++)
		before[i] = stats_read(bpf_map__fd(skel->maps.stats), -1, i);

	from_lan(&udp);
	from_lan(&udp);
	udp.dport = 3478;
	from_lan(&udp);
	from_lan(&(struct pkt){ "192.168.50.10", "8.8.8.8", 6, 8100, 443,
				TH_SYN });
	from_lan(
		&(struct pkt){ "fd50::10", "240e::148", 6, 8100, 443, TH_SYN });
	from_lan(&(struct pkt){ "192.168.50.10", "8.8.8.8", 17, 8100, 53,
				.size = 20 });
	raised("accepted packets", STAT_MAX, 0);
	from_lan(&(struct pkt){ "192.168.50.10", "8.8.8.8", 6, 8102, 443,
				TH_ACK });
	raised("segment without a connection", STAT_NO_FLOW, 1);
	from_lan(&(struct pkt){ "10.99.0.9", "8.8.8.8", 17, 8100, 443,
				.size = 1 });
	raised("sender on another interface", STAT_RP_FILTER, 1);
	from_lan(&(struct pkt){ "192.168.50.10", "8.8.8.8", 17, 1, 443,
				.size = 16, .cut = 22 });
	raised("truncated packet", STAT_MALFORMED, 1);
	from_lan(&frag);
	raised("fragment without a first one", STAT_FRAG_NO_FIRST, 1);
	from_lan(&query);
	raised("fragmented query", STAT_QUERY_DROPPED, 1);
	put_data(skel->maps.dev_addrs, &lan, &none);
	query.more = false;
	query.sport++;
	from_lan(&query);
	put_data(skel->maps.dev_addrs, &lan, &had);
	raised("query without a local address", STAT_QUERY_DROPPED, 1);
	n = build(f, &udp);
	run_frame(skel->progs.uplink_egress, f, n, uplink, MARK_TPROXY, lan, 0);
	raised("packet of a LAN device with the mark of a proxy", STAT_NO_RULE,
	       1);
	put_flow(skel->maps.host_flows,
		 &(struct pkt){ "10.99.0.2", "8.8.8.8", 6, 8100, 443 }, 0,
		 (struct flow){ .noted.state = NOTED_STATE(0, seconds()),
				.gen = 1,
				.out = MAIN });
	check(look(6, "10.99.0.2", 8100, "8.8.8.8", 443, &cookie) == SK_DROP,
	      "delivered without a proxy");
	raised("no proxy", STAT_NO_PROXY, 1);
	udp.dst = "220.181.38.148";
	udp.dport = 443;
	udp.sport = 8103;
	leaves_by(0);
	from_lan(&udp);
	from_lan(&udp);
	raised("flow through an interface that is down", STAT_OIF_DOWN, 1);
	leaves_by(uplink + 1);
	run_frame(skel->progs.uplink_egress, f, n, uplink, MARK_EXIT, lan, 0);
	raised("packet leaving through another interface", STAT_OIF_WRONG, 1);
	leaves_by_any();
	udp.dst = "8.8.8.8";
	full_table();

	begin("[STAT-02] events that do not fit into the ring buffer are counted");
	ring_buffer__consume(ring);
	nseen = 0;
	udp.dport = 443;
	for (i = 0; i < sent; i++) {
		udp.sport = 10000 + i;
		from_lan(&udp);
	}
	ring_buffer__consume(ring);
	check(nseen < sent, "no event lost out of %d", sent);
	raised("full ring buffer", STAT_EVENT_LOST, sent - nseen);
	ring_buffer__free(ring);
}

/* ---- maps */

static struct race_bpf *race;

static int nraces;

/* The packet contains the index of the thread. */
static void *run_race(void *prog)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	__u32 packet[16] = { __sync_fetch_and_add(&nraces, 1) };

	opts.data_in = packet;
	opts.data_size_in = sizeof(packet);
	while (!stop)
		if (bpf_prog_test_run_opts(bpf_program__fd(prog), &opts))
			return (void *)1;
	return NULL;
}

static void load_race(void)
{
	struct bpf_map *map;

	race = race_bpf__open();
	if (!race)
		die("race: %s", strerror(errno));
	bpf_object__for_each_map(map, race->obj)
		bpf_map__set_pin_path(map, NULL);
	if (race_bpf__load(race))
		die("race: %s", strerror(errno));
}

/* run these programs in turn on n threads for secs seconds */
static void run_races(struct bpf_program *const progs[], int nprogs, int n,
		      int secs)
{
	pthread_t threads[8];
	void *failed;
	int i;

	stop = false;
	nraces = 0;
	for (i = 0; i < n; i++)
		pthread_create(&threads[i], NULL, run_race, progs[i % nprogs]);
	sleep(secs);
	stop = true;
	for (i = 0; i < n; i++) {
		pthread_join(threads[i], &failed);
		check(!failed, "thread %d: %s", i, strerror(errno));
	}
}

static void test_replaced(void)
{
	begin("[HASH-01] a map value found by a program stays valid while the program runs, even if the entry is replaced");
	load_race();
	run_races((struct bpf_program *const[]){ race->progs.writer,
						 race->progs.reader },
		  2, 4, 8);
	printf("# %llu reads, %llu of them without an entry; %llu flows written\n",
	       race->bss->nread, race->bss->nmissed, race->bss->nwritten);
	check(race->bss->nread && race->bss->nmarked && race->bss->nwritten,
	      "no reads");
	check(!race->bss->nmixed, "%llu entries changed during a read",
	      race->bss->nmixed);
	check(!race->bss->nstrayed, "%llu other flows were marked as ended",
	      race->bss->nstrayed);
	race_bpf__destroy(race);
}

#define KEYS 64

/* One key always exists while others are added and removed around it. */
static void *write_tables(void *unused)
{
	int fd = bpf_map__fd(race->maps.published_words);
	struct words w = {};
	__u32 n = 0, i, key;

	(void)unused;
	while (!stop) {
		n++;
		key = n & 1 ? 0 : 1 + rand() % (KEYS - 1);
		w.key = key;
		for (i = 0; i < WORDS; i++)
			w.word[i] = n;
		if (n % 8 == 2)
			unpublish(fd, &key);
		else if (!publish(fd, &key, &w))
			return (void *)1;
	}
	return NULL;
}

static void test_published_reads(void)
{
	pthread_t writer;
	void *failed;

	begin("[HASH-02] an entry updated by the daemon is always found and consistent during concurrent changes");
	load_race();
	stop = false;
	pthread_create(&writer, NULL, write_tables, NULL);
	run_races(&race->progs.table_reader, 1, 3, 8);
	pthread_join(writer, &failed);
	check(!failed, "writer: %s", strerror(errno));
	printf("# %llu reads\n", race->bss->nreads);
	check(race->bss->nreads, "no reads");
	check(!race->bss->missed, "%llu reads found no entry",
	      race->bss->missed);
	check(!race->bss->mixed, "%llu reads found a wrong entry",
	      race->bss->mixed);
	race_bpf__destroy(race);
}

/* memory usage reported by the kernel, without the buckets */
static long map_memlock(const struct bpf_map *map)
{
	char path[64], line[128];
	long bytes = -1;
	FILE *f;

	snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", bpf_map__fd(map));
	f = fopen(path, "r");
	while (f && fgets(line, sizeof(line), f))
		if (sscanf(line, "memlock: %ld", &bytes) == 1)
			break;
	if (f)
		fclose(f);
	return bytes;
}

/* run some of the steps once, on a single thread */
static void grow_once(__u32 first, __u32 last)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	static __u32 packet[16];

	opts.data_in = packet;
	opts.data_size_in = sizeof(packet);
	race->bss->first = first;
	race->data->last = last;
	if (bpf_prog_test_run_opts(bpf_program__fd(race->progs.growing), &opts))
		check(false, "grow: %s", strerror(errno));
}

/* Every thread repeatedly adds and removes its own share of the entries, while
 * the kernel grows and shrinks the table.
 */
static void test_grown(void)
{
	long bare, full;

	begin("[HASH-03] a map filled to its limit and emptied by four threads has all entries, then none");
	load_race();
	bare = map_memlock(race->maps.many);
	grow_once(PUT, FIND);
	full = map_memlock(race->maps.many);
	grow_once(TAKE, TAKE);
	race->bss->first = PUT;
	run_races(&race->progs.growing, 1, 4, 12);
	printf("# %llu entries inserted and removed, %llu rejected; %ld bytes empty, %ld full, %ld after\n",
	       race->bss->ngrown, race->bss->nrefused, bare, full,
	       map_memlock(race->maps.many));
	check(race->bss->ngrown > NOTED_MAX, "the map did not grow");
	check(!race->bss->nlost, "%llu entries were not found",
	      race->bss->nlost);
	check(!race->bss->nforeign, "%llu entries belong to another thread",
	      race->bss->nforeign);
	/* a kernel thread refills the per-CPU cache of the allocator */
	check(race->bss->nrefused < race->bss->ngrown / 100 ||
		      !access("/sys/kernel/realtime", F_OK),
	      "%llu entries were rejected", race->bss->nrefused);
	check(full > bare + 1000 * (long)sizeof(struct flow) &&
		      map_memlock(race->maps.many) == bare,
	      "%ld bytes empty, %ld full, %ld after", bare, full,
	      map_memlock(race->maps.many));
	race_bpf__destroy(race);
}

#define FULL_TOLD_MS 11

static int nfull;

static int on_wakeup(void *ctx, void *data, size_t size)
{
	(void)ctx;
	(void)size;
	nfull += *(__u32 *)data == WAKE_FULL;
	return 0;
}

static void test_filled(void)
{
	struct pkt udp = {
		"192.168.50.10", "8.8.8.8", 17, 8200, 443, .size = 1
	};
	struct pkt other = udp;
	struct ring_buffer *ring = ring_buffer__new(
		bpf_map__fd(skel->maps.wakeups), on_wakeup, NULL, NULL);
	struct flow_key key = { .proto = 17 };
	struct flow f = { .noted.state = NOTED_STATE(0, seconds()) };
	int fd = bpf_map__fd(skel->maps.lan_flows);
	struct result r;
	__u32 i;

	if (!ring)
		die("ring buffer: %s", strerror(errno));
	begin("[HASH-04] full map: new flows are dropped, existing ones continue, and the daemon is notified");
	forget_flows();
	r = from_lan(&udp);
	check(r.verdict == TCX_NEXT && r.mark == MARK_TPROXY, "%d %u",
	      r.verdict, r.mark);
	for (i = 1; i < NOTED_MAX; i++) {
		key.saddr.a[0] = htonl(i);
		if (!publish_once(fd, &key, &f))
			die("map lan_flows: entry %u: %s", i, strerror(errno));
	}
	for (i = 0; i < STAT_RELAY; i++)
		before[i] = stats_read(bpf_map__fd(skel->maps.stats), -1, i);
	ring_buffer__consume(ring);
	nfull = 0;
	other.sport++;
	r = from_lan(&other);
	check(r.verdict == TCX_DROP, "new flow: %d", r.verdict);
	raised("new flow", STAT_INSERT_FAILED, 1);
	ring_buffer__consume(ring);
	check(nfull == 1, "the daemon was notified %d times", nfull);
	r = from_lan(&udp);
	check(r.verdict == TCX_NEXT && r.mark == MARK_TPROXY,
	      "existing flow: %d %u", r.verdict, r.mark);
	raised("existing flow", STAT_MAX, 0);
	bpf_map_delete_elem(fd, &key);
	r = from_lan(&other);
	check(r.verdict == TCX_NEXT && r.mark == MARK_TPROXY,
	      "one free entry: %d %u", r.verdict, r.mark);
	ring_buffer__free(ring);
	forget_flows();
}

/* The program reports a full table every 10 ms while the daemon does not read.
 * A ring buffer entry takes 16 bytes.
 */
static void test_woken(void)
{
	struct ring_buffer *ring = ring_buffer__new(
		bpf_map__fd(skel->maps.wakeups), on_wakeup, NULL, NULL);
	struct flow_key key = { .proto = 17 };
	struct flow f = { .noted.state = NOTED_STATE(0, seconds()) };
	int fd = bpf_map__fd(skel->maps.lan_flows);
	struct pkt udp = {
		"192.168.50.10", "8.8.8.8", 17, 8200, 443, .size = 1
	};
	int room = bpf_map__max_entries(skel->maps.wakeups) / 16;
	int i;

	if (!ring)
		die("ring buffer: %s", strerror(errno));
	begin("[WAKE-01] full ring buffer of the daemon: requests are not lost");
	forget_flows();
	for (i = 0; i < NOTED_MAX; i++) {
		key.saddr.a[0] = htonl(i);
		if (!publish_once(fd, &key, &f))
			die("map lan_flows: entry %d: %s", i, strerror(errno));
	}
	ring_buffer__consume(ring);
	nfull = 0;
	for (i = 0; i < room + 10; i++) {
		skel->bss->wanted = 0;
		from_lan(&udp);
		usleep(FULL_TOLD_MS * 1000);
	}
	check(skel->bss->wanted == WAKE_FULL, "wanted: %x", skel->bss->wanted);
	ring_buffer__consume(ring);
	check(nfull > 0 && nfull <= room, "%d entries in a ring buffer of %d",
	      nfull, room);
	ring_buffer__free(ring);
	forget_flows();
}

static bool take_out(__u32 table, const void *key, size_t size, __u64 state)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	struct expire_query query = { .table = table, .state = state };

	opts.data_in = &query;
	opts.data_size_in = sizeof(query);
	memcpy(query.key, key, size);
	if (bpf_prog_test_run_opts(bpf_program__fd(skel->progs.expire), &opts))
		die("expire: %s", strerror(errno));
	return opts.retval;
}

/* The maximum number of entries in one call, half of them used in the meantime.
 */
static void expired_at_once(void)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	static struct expire_query queries[EXPIRE_MAX];
	int fd = bpf_map__fd(skel->maps.lan_flows), i, wrong = 0;
	__u64 was = NOTED_STATE(0, seconds() - 121);
	struct flow_key key = { .proto = 17 };
	struct flow f = {};

	opts.data_in = queries;
	opts.data_size_in = sizeof(queries);
	for (i = 0; i < EXPIRE_MAX; i++) {
		key.sport = htons(i);
		f.noted.state = i & 1 ? NOTED_STATE(0, seconds()) : was;
		put(skel->maps.lan_flows, &key, &f);
		queries[i].table = NOTED_LAN_FLOWS;
		queries[i].state = was;
		memcpy(queries[i].key, &key, sizeof(key));
	}
	if (bpf_prog_test_run_opts(bpf_program__fd(skel->progs.expire), &opts))
		die("expire: %s", strerror(errno));
	check(opts.retval == EXPIRE_MAX / 2, "batch of %d: %u removed",
	      EXPIRE_MAX, opts.retval);
	for (i = 0; i < EXPIRE_MAX; i++) {
		key.sport = htons(i);
		wrong += (!bpf_map_lookup_elem(fd, &key, &f)) != (i & 1);
	}
	check(!wrong, "%d entries are wrong", wrong);
	forget_flows();
}

static void test_expired(void)
{
	const struct {
		struct bpf_map *map;
		__u32 table;
	} t[] = { { skel->maps.host_flows, NOTED_HOST_FLOWS },
		  { skel->maps.lan_flows, NOTED_LAN_FLOWS },
		  { skel->maps.dns_nat, NOTED_DNS_NAT },
		  { skel->maps.udp_local_addrs, NOTED_UDP_LOCAL },
		  { skel->maps.frag_verdicts, NOTED_FRAGS },
		  { skel->maps.dns_query_src, NOTED_QUERIES } };
	char value[256], key[NOTED_KEY], beside[NOTED_KEY];
	struct noted *n = (void *)value;
	__u32 now = seconds();
	size_t size;
	size_t i;
	int fd;

	begin("[EXP-01] an entry is removed only if it has not been used since it was read");
	for (i = 0; i < ARRAY_SIZE(t); i++) {
		fd = bpf_map__fd(t[i].map);
		size = bpf_map__key_size(t[i].map);
		memset(key, i + 1, sizeof(key));
		memset(beside, i + 100, sizeof(beside));
		memset(value, 0, sizeof(value));
		n->state = NOTED_STATE(0, now);
		put(t[i].map, key, value);
		put(t[i].map, beside, value);
		check(!take_out(t[i].table, key, size,
				NOTED_STATE(0, now - 121)),
		      "table %zu: removed although used since", i);
		check(!take_out(t[i].table, key, size,
				NOTED_STATE(FLOW_FIN_ORIG, now)),
		      "table %zu: removed in another state", i);
		check(!bpf_map_lookup_elem(fd, key, value),
		      "table %zu: entry missing", i);
		check(take_out(t[i].table, key, size, NOTED_STATE(0, now)),
		      "table %zu: not removed", i);
		check(bpf_map_lookup_elem(fd, key, value),
		      "table %zu: still present", i);
		check(!take_out(t[i].table, key, size, NOTED_STATE(0, now)),
		      "table %zu: removed twice", i);
		check(!bpf_map_lookup_elem(fd, beside, value),
		      "table %zu: other entry removed", i);
		bpf_map_delete_elem(fd, beside);
	}
	check(!take_out(NOTED_TABLES, key, 0, 0), "invalid table");
	expired_at_once();
}

/* Query the state of a LAN device's connection. Returns the neighbour to probe.
 */
static struct neighbour hushed(const struct pkt *p, __u64 state)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	struct silence_query query = { .key = key_of(p, lan), .state = state };

	opts.data_in = &query;
	opts.data_size_in = sizeof(query);
	opts.data_out = &query;
	opts.data_size_out = sizeof(query);
	if (bpf_prog_test_run_opts(bpf_program__fd(skel->progs.silence), &opts))
		die("silence: %s", strerror(errno));
	check(opts.retval == 1, "returned %u", opts.retval);
	return query.via;
}

static bool is_silent(const struct pkt *p)
{
	struct flow *f = lan_flow(p);

	return f && NOTED_BITS(f->noted.state) & FLOW_SILENT;
}

static void hushed_at_once(void)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	static struct silence_query queries[SILENCE_MAX];
	int fd = bpf_map__fd(skel->maps.lan_flows), i, wrong = 0;
	struct flow_key keys[SILENCE_MAX] = {};
	__u32 now = seconds();
	struct flow f = {};

	opts.data_in = queries;
	opts.data_size_in = sizeof(queries);
	opts.data_out = queries;
	opts.data_size_out = sizeof(queries);
	for (i = 0; i < SILENCE_MAX; i++) {
		keys[i] = (struct flow_key){ .saddr = ip("192.168.50.12"),
					     .sport = htons(i),
					     .proto = 6,
					     .ifindex = lan };
		queries[i].key = keys[i];
		queries[i].state = NOTED_STATE(FLOW_ANSWERED, now - 130);
		f.noted.state = i & 1 ? NOTED_STATE(FLOW_ANSWERED, now) :
					queries[i].state;
		put(skel->maps.lan_flows, &keys[i], &f);
	}
	if (bpf_prog_test_run_opts(bpf_program__fd(skel->progs.silence), &opts))
		die("silence: %s", strerror(errno));
	for (i = 0; i < SILENCE_MAX; i++) {
		bpf_map_lookup_elem(fd, &keys[i], &f);
		wrong += NOTED_BITS(f.noted.state) !=
			 (FLOW_ANSWERED | (i & 1 ? 0 : FLOW_SILENT));
		wrong += queries[i].via.ifindex != 0;
	}
	check(opts.retval == SILENCE_MAX && !wrong,
	      "batch of %u, every other one used since: %d wrong", opts.retval,
	      wrong);
	forget_flows();
}

/* Neighbour states: 10 is reachable, 11 stale, 12 failed, 13 unknown, and the
 * address of 14 belongs to another device. 192.168.60.1 is routed via 11,
 * 192.168.61.1 via 12.
 */
static void test_silenced(void)
{
	static const __u8 mac[] = { 2, 0, 0, 0, 0, 0x50 };
	const struct {
		const char *who;
		const char *via;
		__u32 idle;
		__u32 bits;
		bool silent;
	} t[] = {
		{ "192.168.50.10", "192.168.50.10", 60, 0, false },
		{ "192.168.50.10", "192.168.50.10", 121, 0, false },
		{ "192.168.50.10", "192.168.50.10", 7440, 0, false },
		{ "192.168.50.10", NULL, 7442, 0, true },
		{ "192.168.50.10", "192.168.50.10", 118, FLOW_FIN_ORIG, false },
		{ "192.168.50.10", NULL, 122, FLOW_FIN_ORIG, true },
		{ "192.168.50.10", NULL, 122, FLOW_FIN_REPLY, true },
		{ "192.168.50.11", "192.168.50.11", 122, 0, false },
		{ "192.168.50.12", "192.168.50.12", 118, 0, false },
		{ "192.168.50.12", NULL, 122, 0, true },
		{ "192.168.50.13", "192.168.50.13", 118, 0, false },
		{ "192.168.50.13", NULL, 122, 0, true },
		{ "192.168.50.14", "192.168.50.14", 118, 0, false },
		{ "192.168.50.14", NULL, 122, 0, true },
		{ "192.168.60.1", "192.168.50.11", 122, 0, false },
		{ "192.168.60.1", NULL, 7442, 0, true },
		{ "192.168.61.1", "192.168.50.12", 118, 0, false },
		{ "192.168.61.1", NULL, 122, 0, true },
		{ "10.99.0.7", NULL, 118, 0, false },
		{ "10.99.0.7", NULL, 122, 0, true },
		{ "fd50::10", "fd50::10", 7440, 0, false },
		{ "fd50::11", "fd50::11", 122, 0, false },
		{ "fd50::12", "fd50::12", 118, 0, false },
		{ "fd50::12", NULL, 122, 0, true },
		{ "fd50::13", NULL, 122, 0, true },
		{ "fe80::10", NULL, 122, 0, false },
		{ "fe80::10", NULL, 7442, 0, true },
		{ "fd60::1", "fd50::11", 122, 0, false },
		{ "fd61::1", NULL, 122, 0, true },
	};
	static const char *const network[] = {
		"ip neigh replace 192.168.50.10 dev lan0 nud permanent lladdr 02:00:00:00:00:50",
		"ip neigh replace 192.168.50.11 dev lan0 nud stale lladdr 02:00:00:00:00:50",
		"ip neigh replace 192.168.50.12 dev lan0 nud failed",
		"ip neigh replace 192.168.50.14 dev lan0 nud permanent lladdr 02:00:00:00:00:51",
		"ip neigh replace fd50::10 dev lan0 nud permanent lladdr 02:00:00:00:00:50",
		"ip neigh replace fd50::11 dev lan0 nud stale lladdr 02:00:00:00:00:50",
		"ip neigh replace fd50::12 dev lan0 nud failed",
		"ip route add 192.168.60.0/24 via 192.168.50.11",
		"ip route add 192.168.61.0/24 via 192.168.50.12",
		"ip route add fd60::/64 via fd50::11",
		"ip route add fd61::/64 via fd50::12",
	};
	struct pkt p = { NULL, "8.8.8.8", 6, 5700, 443, TH_ACK }, in;
	struct flow flow = { .noted.source = mac_id(mac) }, *f;
	struct neighbour via;
	struct result r;
	size_t i;

	begin("[EXP-07] an idle connection of a LAN device is considered ended when the device is gone, and continues when it sends");
	for (i = 0; i < ARRAY_SIZE(network); i++)
		sh(network[i]);
	forget_flows();
	for (i = 0; i < ARRAY_SIZE(t); i++) {
		p.src = t[i].who;
		p.dst = strchr(p.src, ':') ? "2001:4860:4860::8888" : "8.8.8.8";
		flow.noted.state = NOTED_STATE(FLOW_ANSWERED | t[i].bits,
					       seconds() - t[i].idle);
		put_flow(skel->maps.lan_flows, &p, lan, flow);
		via = hushed(&p, flow.noted.state);
		check(is_silent(&p) == t[i].silent, "%s, %u s, %#x: %d",
		      t[i].who, t[i].idle, t[i].bits, is_silent(&p));
		check(t[i].via ? via.ifindex == lan && same(&via.ip, t[i].via) :
				 !via.ifindex,
		      "%s, %u s, %#x: asks %u %08x", t[i].who, t[i].idle,
		      t[i].bits, via.ifindex, via.ip.a[3]);
		forget_flows();
	}

	p = (struct pkt){ "192.168.50.12", "8.8.8.8", 6, 5701, 443, TH_SYN };
	from_lan(&p);
	flow = *lan_flow(&p);
	flow.noted.state = NOTED_STATE(FLOW_ANSWERED, seconds() - 130);
	put_flow(skel->maps.lan_flows, &p, lan, flow);
	hushed(&p, NOTED_STATE(FLOW_ANSWERED, seconds() - 140));
	check(!is_silent(&p), "marked as idle although used since");
	hushed(&p, flow.noted.state);
	check(is_silent(&p), "not marked as idle");
	in = (struct pkt){ "8.8.8.8", "192.168.50.12", 6, 443,
			   5701,      TH_FIN | TH_ACK };
	run(skel->progs.lan_egress, &in, lan);
	f = lan_flow(&p);
	check(NOTED_BITS(f->noted.state) ==
			      (FLOW_ANSWERED | FLOW_SILENT | FLOW_FIN_REPLY) &&
		      seconds() - NOTED_SEEN(f->noted.state) >= 130,
	      "changed by a packet to the device: %llx", f->noted.state);
	p.flags = TH_ACK;
	r = from_lan(&p);
	check(r.verdict == TCX_NEXT && r.mark == MARK_TPROXY,
	      "does not continue: %d %u", r.verdict, r.mark);
	f = lan_flow(&p);
	check(NOTED_BITS(f->noted.state) == (FLOW_ANSWERED | FLOW_FIN_REPLY) &&
		      seconds() - NOTED_SEEN(f->noted.state) <= 1,
	      "still idle after a packet from the device: %llx",
	      f->noted.state);
	forget_flows();
	hushed_at_once();
	sh("ip route del 192.168.60.0/24; ip route del 192.168.61.0/24;"
	   "ip route del fd60::/64; ip route del fd61::/64;"
	   "ip neigh flush dev lan0 nud all");
}

static void place(void)
{
	struct ifreq ifr = { .ifr_name = "lan0" };
	int fd;

	if (unshare(CLONE_NEWNET))
		die("network namespace: %s", strerror(errno));
	sh("ip link set lo up;"
	   "ip link add lan0 type veth peer name lan1;"
	   "ip link add up0 type veth peer name up1;"
	   "ip addr add 192.168.50.1/24 dev lan0;"
	   "ip addr add fd50::1/64 dev lan0 nodad;"
	   "ip addr add 10.99.0.2/24 dev up0;"
	   "ip addr add fd99::2/64 dev up0 nodad;"
	   "ip link set lan0 up; ip link set lan1 up;"
	   "ip link set up0 up; ip link set up1 up;"
	   "sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1;"
	   "ip route add default via 10.99.0.1;"
	   "ip -6 route add default via fd99::1");
	lan = if_nametoindex("lan0");
	uplink = if_nametoindex("up0");
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0 || ioctl(fd, SIOCGIFHWADDR, &ifr))
		die("lan0: %s", strerror(errno));
	memcpy(gate_mac, ifr.ifr_hwaddr.sa_data, 6);
	close(fd);
}

/* Kernel functions called by name (kfuncs) are listed in this section of the
 * BTF of an object. They have no stable API.
 */
static void test_only_helpers(void)
{
	const struct bpf_object *const objects[] = { skel->obj,
						     not_ready->obj };
	unsigned int i;

	begin("[LOAD-02] programs call no kfuncs, which have no stable API");
	for (i = 0; i < ARRAY_SIZE(objects); i++)
		check(btf__find_by_name_kind(bpf_object__btf(objects[i]),
					     ".ksyms",
					     BTF_KIND_DATASEC) == -ENOENT,
		      "%s calls a kfunc", bpf_object__name(objects[i]));
}

int main(void)
{
	struct bpf_map *map;

	printf("TAP version 13\n");
	place();
	skel = bpfroute_bpf__open();
	not_ready = not_ready_bpf__open_and_load();
	if (!skel || !not_ready)
		die("open: %s", strerror(errno));
	bpf_object__for_each_map(map, skel->obj)
		bpf_map__set_pin_path(map, NULL);
	begin("[LOAD-01] all programs pass the verifier of this kernel");
	write_policy();
	check(true, "loaded");
	test_only_helpers();

	test_route_program();
	test_who_asked();
	test_judged();
	test_constant();
	test_moved();
	test_announced();
	test_whose();
	test_no_connection();
	test_refused();
	test_hijacked();
	test_fragments();
	test_headers();
	test_stun_shapes();
	test_stun_not();
	test_stun_in_pieces();
	test_stun_once();
	test_stun_route();
	test_closing();
	test_uplinks();
	test_exits();
	test_kept_blocked();
	test_delivered();
	test_random_frames();
	test_races();
	test_interrupted();
	test_counted();
	test_replaced();
	test_published_reads();
	test_grown();
	test_filled();
	test_woken();
	test_expired();
	test_silenced();
	end_case();
	printf("1..%d\n# Totals: pass:%d fail:%d\n", ntests, ntests - failures,
	       failures);
	return failures ? 1 : 0;
}
