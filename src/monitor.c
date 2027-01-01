// SPDX-License-Identifier: GPL-2.0-or-later
/* Monitor: serves a web page and a stream of events on a loopback port, as
 * described in doc/monitor.md. Runs as a child of the daemon. It only keeps the
 * ring buffer and the pipes from its parent, and drops all privileges and
 * access to the file system before accepting connections.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "monitor: " __VA_ARGS__
#include <errno.h>
#include <malloc.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/landlock.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include "address.h"
#include "answers.h"
#include "child.h"
#include "conf.h"
#include "domain.h"
#include "entry.h"
#include "geoip.h"
#include "json.h"
#include "machines.h"
#include "monitor.h"
#include "pages.h"
#include "pin.h"
#include "privileges.h"
#include "publish.h"
#include "records.h"
#include "services.h"
#include "stats.h"
#include "tab.h"
#include "units.h"
#include "bpf/event.h"
#include "bpf/stats.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/loop.h"
#include "lib/sandbox.h"

#define VERSION_OF_EVENTS 2

enum dir { DIR_OUT, DIR_IN, DIR_LAN };
static const char *const dir_name[] = { "out", "in", "lan" };

static double now_s(void)
{
	struct timespec t;

	clock_gettime(CLOCK_REALTIME, &t);
	return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

struct row {
	uint64_t cookie;
	uint32_t id;
	uint8_t dir, proto;
	/* reported as ended, but may become active again */
	bool silent;
	char *line;
};

/* Recent events. When a line is evicted while its flow is still open, it is
 * moved to the row of the flow, so that new pages still receive it.
 */
struct past {
	char *line;
	struct row *row;
	uint32_t id;
};

#define PAST_MAX 8000
#define PAST_BYTES (1024u * 1024)
static struct past past[PAST_MAX];
static int oldest, npast;
static size_t past_bytes;
static void forget_oldest(void)
{
	struct past *p = &past[oldest];

	past_bytes -= strlen(p->line);
	if (p->row && p->row->id == p->id)
		p->row->line = p->line;
	else
		free(p->line);
	oldest = (oldest + 1) % PAST_MAX;
	npast--;
}

/* Common substrings. In stored lines they are replaced by a single byte,
 * similar to kernel/kallsyms.c. JSON contains no bytes below 0x20. If one
 * string is a prefix of another, the longer one comes first.
 */
static const char *const words[] = {
	"data: {\"t\":\"begin\",\"id\":",
	"data: {\"t\":\"end\",\"id\":",
	"data: {\"t\":\"dns\",\"ts\":",
	",\"ts\":",
	",\"dir\":\"out\",\"proto\":\"tcp\",\"src\":null,\"sport\":null,\"dst\":\"",
	",\"dir\":\"out\",\"proto\":\"udp\",\"src\":\"",
	",\"dir\":\"lan\",\"proto\":\"tcp\",\"src\":\"",
	",\"dir\":\"lan\",\"proto\":\"udp\",\"src\":\"",
	"\",\"sport\":",
	",\"dst\":\"",
	"\",\"dport\":",
	",\"proc\":",
	",\"pid\":",
	",\"unit\":",
	".service\"",
	",\"if\":null,\"if_lan\":null,\"mac\":null,\"device\":null,\"inbound\":null,\"machine\":null",
	",\"if\":\"",
	"\",\"if_lan\":true,\"mac\":\"",
	"\",\"inbound\":null,\"machine\":",
	",\"out\":",
	",\"rule\":\"",
	",\"name\":",
	",\"proxy\":false,\"relay\":false,\"resolver\":false,\"src_geo\":null,\"dst_geo\":",
	",\"proxy\":true,\"relay\":false,\"resolver\":false,\"src_geo\":null,\"dst_geo\":",
	"{\"org\":\"",
	"\",\"asn\":\"AS",
	"\",\"cc\":\"",
	",\"rcode\":0,\"ips\":[\"",
	"null",
	"\"}}\n\n",
	"}\n\n",
};

static_assert(ARRAY_SIZE(words) < ' ', "JSON may have the byte itself");

static size_t word_at(const char *s)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(words); i++)
		if (*s == *words[i] && !strncmp(s, words[i], strlen(words[i])))
			return i + 1;
	return 0;
}

static void pack_line(char *line)
{
	const char *from = line;
	size_t word;

	while (*from) {
		word = word_at(from);
		if (word) {
			*line++ = (char)word;
			from += strlen(words[word - 1]);
		} else {
			*line++ = *from++;
		}
	}
	*line = '\0';
}

static void send_text(struct page *page, const char *s, size_t n)
{
	if (page)
		page_send(page, s, n);
	else
		pages_send(s, n);
}

/* page: NULL for all pages that receive events */
static void send_packed(struct page *page, const char *line)
{
	const char *word;
	size_t n;

	while (*line) {
		for (n = 0; (unsigned char)line[n] >= ' '; n++)
			;
		send_text(page, line, n);
		line += n;
		if (!*line)
			break;
		word = words[*line++ - 1];
		send_text(page, word, strlen(word));
	}
}

/* takes ownership of line, which is compressed */
static void remember_event(char *line, struct row *row)
{
	struct past *p;

	if (!line)
		exit(1);
	past_bytes += strlen(line);
	while (npast == PAST_MAX || (npast && past_bytes > PAST_BYTES))
		forget_oldest();
	p = &past[(oldest + npast++) % PAST_MAX];
	p->line = line;
	p->row = row;
	p->id = row ? row->id : 0;
}

static void send_event(struct js *j, struct row *row)
{
	char text[sizeof(j->b) + 16];
	int n;

	if (j->cut)
		return;
	n = snprintf(text, sizeof(text), "data: %s}\n\n", j->b);
	pages_send(text, (size_t)n);
	pack_line(text);
	remember_event(strdup(text), row);
}

/* ---- the fields ---- */
static void jbegin(struct js *j, const char *type)
{
	jraw(j, "{\"t\":\"%s\"", type);
}

static void jnow(struct js *j)
{
	jraw(j, ",\"ts\":%.3f", now_s());
}

static void jaddr(struct js *j, const char *key, const struct ip *ip)
{
	bool unset = is_zero(ip) || (is_v4(ip) && !ip->a[3]);

	jtext(j, key, unset ? NULL : ip_str(ip));
}

static void jgeo(struct js *j, const char *key, const struct ip *ip)
{
	struct geo geo;

	if (!geoip_find(ip, &geo)) {
		jtext(j, key, NULL);
		return;
	}
	jraw(j, ",\"%s\":{\"org\":", key);
	jstr(j, geo.org);
	jtext(j, "asn", geo.asn);
	jtext(j, "cc", geo.cc);
	jraw(j, "}");
}

static const char *proto_name(int proto, char *buf, size_t n)
{
	switch (proto) {
	case IPPROTO_TCP:
		return "tcp";
	case IPPROTO_UDP:
		return "udp";
	case IPPROTO_ICMP:
		return "icmp";
	case IPPROTO_ICMPV6:
		return "icmpv6";
	case IPPROTO_IGMP:
		return "igmp";
	case IPPROTO_SCTP:
		return "sctp";
	case IPPROTO_DCCP:
		return "dccp";
	case IPPROTO_GRE:
		return "gre";
	case IPPROTO_UDPLITE:
		return "udplite";
	default:
		snprintf(buf, n, "ip/%d", proto);
		return buf;
	}
}

/* ---- what is shown ---- */
struct listener {
	uint32_t pid, sockets;
	struct program program;
};

/* A process, or a device identified by number. inbound: set if the device is
 * connected through one. ifindex: ingress interface; lan: whether it belongs to
 * lan.
 */
struct who {
	uint32_t pid, ifindex;
	bool lan;
	uint64_t device;
	char inbound[INBOUND_NAME];
	struct program program;
};

static struct ring_buffer *ring;
static int notes = -1, host_flows = -1, lan_flows = -1;
static struct record_maps maps;
static int stats = -1, relay_stats = -1;
static struct tab by_cookie, by_flow, udp_socks, listeners, listening;
static uint32_t next_id = 1;

/* Name used by the rule: the one with must if the rule has it, otherwise the
 * most recent.
 */
static bool find_name(const struct domain_key *key, uint32_t rule,
		      struct asked *a)
{
	__u64 must = rule < RULE_MAX ? conf->routes[rule].match & conf->must :
				       0;
	struct asked with_must;
	struct known_domain known;
	uint32_t flushed, zero = 0, at;

	if (bpf_map_lookup_elem(maps.flushes, &zero, &flushed) ||
	    !published(maps.domains, key, &known) || known.flushed != flushed ||
	    !record_read(&maps, key, known.last, a))
		return false;
	if (domain_bits(conf, a->name) & must)
		return true;
	for (at = must ? known.must : 0;
	     at && record_read(&maps, key, at - 1, &with_must);
	     at = with_must.next) {
		if (domain_bits(conf, with_must.name) & must) {
			*a = with_must;
			break;
		}
	}
	return true;
}

/* Name associated with an address for a client, using the same lookup as the
 * programs.
 */
static const char *name_of(const struct flow_event *s)
{
	struct domain_key key = { .ip = s->key.daddr, .who = s->process };
	bool device = s->key.ifindex || s->flags & EVENT_DEVICE;
	static struct asked a;

	key.kind = device ? ASKED_BY_LAN : ASKED_BY_PROCESS;

	if (s->key.ifindex)
		memcpy(&key.who, s->mac.a, sizeof(s->mac.a));
	if (key.who && find_name(&key, s->rule, &a))
		return a.name;
	key.kind = ASKED_BY_PROGRAM;
	if (device || !s->program.proc[0] ||
	    bpf_map_lookup_elem(maps.programs, &s->program, &key.who))
		return NULL;
	return find_name(&key, s->rule, &a) ? a.name : NULL;
}

static bool has_ports(int proto)
{
	return proto == IPPROTO_TCP || proto == IPPROTO_UDP ||
	       proto == IPPROTO_SCTP || proto == IPPROTO_DCCP ||
	       proto == IPPROTO_UDPLITE;
}

/* Write the fields of the local process or the device. */
static void jwho(struct js *j, enum dir side, const struct who *w,
		 const struct ip *src)
{
	bool mac = w->device && DEVICE_IS_MAC(w->device);
	char dev[IF_NAMESIZE] = "";
	bool lan = side == DIR_LAN;

	/* empty if the interface no longer exists */
	if (w->ifindex)
		if_indextoname(w->ifindex, dev);
	jtext(j, "proc", lan ? NULL : w->program.proc);
	jnum(j, "pid", !lan && w->pid, w->pid);
	jtext(j, "unit", lan ? NULL : service_of(w->program.cgroup));
	jtext(j, "if", dev);
	if (dev[0])
		jbool(j, "if_lan", w->lan);
	else
		jtext(j, "if_lan", NULL);
	jtext(j, "mac", mac ? device_str(w->device) : NULL);
	jtext(j, "device", w->device ? device_str(w->device) : NULL);
	jtext(j, "inbound", w->inbound);
	jtext(j, "machine", w->lan ? machine_of(src) : NULL);
}

static void count(struct tab *t, const void *key, int by)
{
	int *n = tab_get(t, key);

	if (!n && by > 0)
		n = tab_put(t, key);
	if (!n)
		return;
	*n += by;
	if (*n <= 0)
		tab_del(t, key);
}

static void tell_end(uint32_t id)
{
	struct js j = { .n = 0 };

	jbegin(&j, "end");
	jnum(&j, "id", true, id);
	jnow(&j);
	send_event(&j, NULL);
}

static void end_row(struct tab *t, const void *key)
{
	struct row *r = tab_get(t, key);

	if (!r)
		return;
	if (!r->silent)
		tell_end(r->id);
	if (t == &by_flow && r->cookie)
		count(&udp_socks, &r->cookie, -1);
	free(r->line);
	memset(r, 0, sizeof(*r));
	tab_del(t, key);
}

/* Outgoing TCP connections are identified by their socket, all others by their
 * flow.
 */
static struct row *begin_row(const struct flow_event *s, enum dir dir)
{
	bool socket = s->key.proto == IPPROTO_TCP && dir != DIR_LAN;
	struct tab *t = socket ? &by_cookie : &by_flow;
	const void *key = socket ? (const void *)&s->cookie :
				   (const void *)&s->key;
	struct flow_key old;
	struct row *r;
	int victim;

	end_row(t, key);
	victim = tab_victim(t);
	if (victim >= 0) {
		memcpy(&old, tab_key(t, (unsigned int)victim), t->ks);
		end_row(t, &old);
	}
	r = tab_put(t, key);
	r->id = next_id++;
	r->cookie = s->cookie;
	r->dir = (uint8_t)dir;
	r->proto = s->key.proto;
	if (!socket && s->cookie)
		count(&udp_socks, &s->cookie, 1);
	return r;
}

static void end_socket(uint64_t cookie)
{
	struct flow_key key;

	end_row(&by_cookie, &cookie);
	if (!tab_get(&udp_socks, &cookie))
		return;
	for (unsigned int i = 0; i < by_flow.cap; i++) {
		if (!by_flow.used[i] ||
		    ((struct row *)tab_val(&by_flow, i))->cookie != cookie)
			continue;
		memcpy(&key, tab_key(&by_flow, i), sizeof(key));
		end_row(&by_flow, &key);
	}
}

/* not hijacked, due to a rule of the dns section */
static bool resolver(const struct flow_event *s)
{
	for (int i = 0; i < conf->ndns; i++) {
		if (conf->dns[i].out == DNS_PASS && conf->dns[i].match &&
		    (s->bits & conf->dns[i].match) == conf->dns[i].match)
			return true;
	}
	return false;
}

/* Connections of devices behind an inbound are sent from local sockets and end
 * when the socket does. Only the event attributes them to the device.
 */
static void send_begin(const struct flow_event *s, enum dir dir,
		       const struct who *who)
{
	bool in = dir == DIR_IN, device = !in && s->flags & EVENT_DEVICE;
	struct ip src = s->key.saddr;
	__be16 sport = device ? s->origin.port : s->key.sport;
	bool ports = has_ports(s->key.proto);
	struct row *row = !in && s->out >= OUT_MAX ? NULL : begin_row(s, dir);
	uint32_t id = row ? row->id : next_id++;
	struct js j = { .n = 0 };
	char proto[16];

	if (device)
		memcpy(&src, s->origin.addr, sizeof(src));
	jbegin(&j, "begin");
	jnum(&j, "id", true, id);
	jnow(&j);
	dir = device ? DIR_LAN : dir;
	jtext(&j, "dir", dir_name[dir]);
	jtext(&j, "proto", proto_name(s->key.proto, proto, sizeof(proto)));
	jaddr(&j, "src", &src);
	jnum(&j, "sport", ports && sport, ntohs(sport));
	jaddr(&j, "dst", &s->key.daddr);
	jnum(&j, "dport", ports, ntohs(s->key.dport));
	jwho(&j, dir, who, &src);
	jnum(&j, "out", !in, s->out);
	jtext(&j, "rule",
	      !in && s->rule < conf->nroutes ? conf->route_text[s->rule] :
					       NULL);
	jtext(&j, "name", in ? NULL : name_of(s));
	jbool(&j, "proxy", s->flags & EVENT_PROXY);
	jbool(&j, "relay", s->flags & EVENT_FORCED);
	jbool(&j, "resolver", !in && resolver(s));
	jgeo(&j, "src_geo", &src);
	jgeo(&j, "dst_geo", &s->key.daddr);
	send_event(&j, row);
	/* rejected */
	if (!row)
		tell_end(id);
}

static struct who who_of(const struct flow_event *s)
{
	struct who who = { .ifindex = s->key.ifindex, .lan = s->key.ifindex };

	if (s->flags & EVENT_DEVICE) {
		who.device = s->process;
		memcpy(who.inbound, s->origin.inbound, INBOUND_NAME - 1);
	} else if (who.ifindex) {
		memcpy(&who.device, s->mac.a, sizeof(s->mac.a));
	} else {
		who.pid = s->pid;
		who.program = s->program;
	}
	return who;
}

/* Find the listener for a connection, with the priorities of the kernel: a
 * specific address before a wildcard, and IPv4 before dual-stack.
 */
static const struct listener *listener_of(const struct flow_key *key)
{
	struct endpoint at = { .ip = key->daddr, .port = key->dport };
	const struct listener *l = tab_get(&listeners, &at);

	if (!l && is_v4(&key->daddr)) {
		at.ip = (struct ip){ { 0, 0, MAPPED, 0 } };
		l = tab_get(&listeners, &at);
	}
	if (!l) {
		at.ip = (struct ip){};
		l = tab_get(&listeners, &at);
	}
	return l;
}

static void begin_listening(const struct flow_event *s)
{
	struct endpoint at = { .ip = s->key.daddr, .port = s->key.dport };
	struct listener *l = tab_get(&listeners, &at);

	if (tab_get(&listening, &s->cookie))
		return;
	*(struct endpoint *)tab_put(&listening, &s->cookie) = at;
	if (!l)
		l = tab_put(&listeners, &at);
	l->sockets++;
	l->pid = s->pid;
	l->program = s->program;
}

static void end_listening(uint64_t cookie)
{
	const struct endpoint *at = tab_get(&listening, &cookie);
	struct listener *l = at ? tab_get(&listeners, at) : NULL;

	if (l && !--l->sockets)
		tab_del(&listeners, at);
	tab_del(&listening, &cookie);
}

/* Report a connection or a datagram from a new peer. The program is unknown if
 * the socket was created for a device behind an inbound, which never contacted
 * this peer.
 */
static void inbound(const struct flow_event *s)
{
	const struct listener *l;
	struct who who = {};

	if (s->key.proto == IPPROTO_TCP) {
		l = listener_of(&s->key);
		if (l) {
			who.pid = l->pid;
			who.program = l->program;
		}
	} else if (!(s->flags & EVENT_DEVICE)) {
		who.pid = s->pid;
		who.program = s->program;
	}
	who.ifindex = s->ifindex;
	who.lan = s->flags & EVENT_FROM_LAN;
	send_begin(s, DIR_IN, &who);
}

static int on_event(void *ctx, void *data, size_t size)
{
	struct flow_event copy, *s = &copy;
	struct who who;

	(void)ctx;
	if (size < sizeof(copy))
		return 0;
	memcpy(&copy, data, sizeof(copy));
	if (!(copy.flags & EVENT_DEVICE))
		copy.program.proc[PROC_NAME - 1] = '\0';
	who = who_of(s);
	switch (s->what) {
	case EVENT_HOST:
		send_begin(s, DIR_OUT, &who);
		break;
	case EVENT_LAN:
		send_begin(s, DIR_LAN, &who);
		break;
	case EVENT_INBOUND:
		inbound(s);
		break;
	case EVENT_CLOSED:
		if (s->cookie) {
			end_listening(s->cookie);
			end_socket(s->cookie);
		} else {
			end_row(&by_flow, &s->key);
		}
		break;
	case EVENT_LISTEN:
		begin_listening(s);
		break;
	default:
		break;
	}
	return 0;
}

/* Handle a response of the relay. */
static void on_note(struct dns_note *n)
{
	static const struct ip none;
	struct who who = { .ifindex = n->query.ifindex,
			   .lan = n->query.ifindex };
	bool lan = from_device(&n->query);
	struct js j = { .n = 0 };

	n->name[sizeof(n->name) - 1] = '\0';
	if (n->nips > DNS_NOTE_IPS)
		n->nips = DNS_NOTE_IPS;
	if (lan)
		who.device = n->query.noted.source;
	if (n->query.device) {
		memcpy(who.inbound, n->query.origin.inbound, INBOUND_NAME - 1);
		memcpy(&n->client, n->query.origin.addr, sizeof(n->client));
	} else if (!lan) {
		who.pid = PROCESS_PID(n->query.noted.source);
		who.program = n->query.program;
		who.program.proc[PROC_NAME - 1] = '\0';
	}
	jbegin(&j, "dns");
	jnow(&j);
	jtext(&j, "dir", dir_name[lan ? DIR_LAN : DIR_OUT]);
	jaddr(&j, "src", &n->client);
	jwho(&j, lan ? DIR_LAN : DIR_OUT, &who, &n->client);
	jtext(&j, "name", n->name[0] ? n->name : ".");
	jnum(&j, "qtype", true, n->qtype);
	jnum(&j, "rcode", true, n->rcode);
	jraw(&j, ",\"ips\":[");
	for (int i = 0; i < n->nips; i++) {
		jraw(&j, i ? "," : "");
		jstr(&j, ip_str(&n->ips[i]));
	}
	jraw(&j, "]");
	jgeo(&j, "geo", n->nips ? n->ips : &none);
	jnum(&j, "out", true, n->out);
	jbool(&j, "cached", n->cached);
	send_event(&j, NULL);
}

/* the event that started the flow */
static const char *line_of(const struct row *r)
{
	const struct past *p;

	if (r->line)
		return r->line;
	for (int i = npast; i-- > 0;) {
		p = &past[(oldest + i) % PAST_MAX];
		if (p->row == r && p->id == r->id)
			return p->line;
	}
	return NULL;
}

static void fall_silent(struct row *r)
{
	tell_end(r->id);
	r->silent = true;
}

/* Report a flow that is active again, with a new id. */
static void go_on(struct row *r)
{
	const char *was = line_of(r);
	char *line;

	if (!was)
		return;
	/* the first byte replaces everything before the id */
	if (asprintf(&line, "%c%u%s", *was, next_id,
		     was + 1 + strspn(was + 1, "0123456789")) < 0)
		exit(1);
	free(r->line);
	r->line = NULL;
	r->id = next_id++;
	r->silent = false;
	send_packed(NULL, line);
	remember_event(line, r);
}

/* End flows that have no socket: those removed from the map, closed by both
 * sides, or idle for UDP_IDLE. TCP connections of LAN hosts marked with
 * FLOW_SILENT are reported as ended, and reported again if they become active.
 */
static void expire(void)
{
	struct flow_key key, back;
	struct timespec t;
	struct flow f;
	struct row *r;
	uint32_t bits;
	bool over;

	clock_gettime(CLOCK_MONOTONIC, &t);
	for (unsigned int i = 0; i < by_flow.cap; i++) {
		if (!by_flow.used[i])
			continue;
		r = tab_val(&by_flow, i);
		memcpy(&key, tab_key(&by_flow, i), sizeof(key));
		back = key;
		if (r->dir == DIR_IN) {
			back.saddr = key.daddr;
			back.daddr = key.saddr;
			back.sport = key.dport;
			back.dport = key.sport;
		}
		over = !noted_read(r->dir == DIR_LAN ? lan_flows : host_flows,
				   &back, &f);
		bits = over ? 0 : NOTED_BITS(f.noted.state);
		over = over || (r->dir == DIR_IN) != (f.kind == FLOW_INBOUND) ||
		       (bits & FLOW_OVER) == FLOW_OVER ||
		       (r->proto == IPPROTO_UDP &&
			(int32_t)((uint32_t)t.tv_sec -
				  NOTED_SEEN(f.noted.state)) > UDP_IDLE);
		if (over)
			end_row(&by_flow, &key);
		else if (bits & FLOW_SILENT && !r->silent)
			fall_silent(r);
		else if (!(bits & FLOW_SILENT) && r->silent)
			go_on(r);
	}
}

/* events lost since the monitor was started */
static __u64 lost, lost_before;

static __u64 lost_ever(void)
{
	return stats_read(stats, relay_stats, STAT_EVENT_LOST) +
	       stats_read(stats, relay_stats, STAT_ANSWER_LOST);
}

static size_t lost_line(char *line, size_t size)
{
	return (size_t)snprintf(
		line, size, "data: {\"t\":\"lost\",\"ts\":%.3f,\"n\":%llu}\n\n",
		now_s(), lost);
}

static void tell_lost(void)
{
	__u64 n = lost_ever() - lost_before;
	char line[96];

	if (n == lost)
		return;
	lost = n;
	pages_send(line, lost_line(line, sizeof(line)));
}

static void send_open(struct page *p, const struct tab *t)
{
	const struct row *r;

	for (unsigned int i = 0; i < t->cap; i++) {
		r = tab_val(t, i);
		if (t->used[i] && r->line && !r->silent)
			send_packed(p, r->line);
	}
}

static void send_hello(struct page *p)
{
	char host[64] = "";
	struct js j = { .n = 0 };

	gethostname(host, sizeof(host) - 1);
	jraw(&j, "data: ");
	jbegin(&j, "hello");
	jnum(&j, "v", true, VERSION_OF_EVENTS);
	jtext(&j, "version", VERSION);
	jtext(&j, "host", host);
	jraw(&j, ",\"outs\":{");
	for (int i = 0; i < conf->nouts; i++) {
		if (!conf->outs[i].name[0])
			continue;
		jraw(&j, "\"%d\":{\"name\":", i);
		jstr(&j, conf->outs[i].name);
		jraw(&j, ",\"type\":\"%s\"},",
		     conf->outs[i].port ? "proxy" : "direct");
	}
	jraw(&j, "\"%d\":{\"name\":\"reject\",\"type\":\"reject\"}}}\n\n",
	     OUT_REJECT);
	page_send(p, j.b, j.n);
}

/* Send what has happened to a page that was just opened. */
static void on_open(struct page *p)
{
	char line[96];

	send_hello(p);
	send_open(p, &by_cookie);
	send_open(p, &by_flow);
	for (int i = 0; i < npast; i++)
		send_packed(p, past[(oldest + i) % PAST_MAX].line);
	if (lost)
		page_send(p, line, lost_line(line, sizeof(line)));
}

/* ---- the child ---- */
/* The system bus grants root all requests, including starting services, without
 * requiring any capability.
 */
static void become_user(void)
{
	privileges_user(conf->monitor_uid, 0);
	/* cleared when the user changes */
	prctl(PR_SET_PDEATHSIG, SIGKILL);
}

/* Drop all capabilities, and restrict file system access to the system bus,
 * used to get container names, the cgroup directories, and the directory of the
 * GeoIP database. No new network sockets can be created.
 */
static void confine(void)
{
	const __u64 read = LANDLOCK_ACCESS_FS_READ_FILE |
			   LANDLOCK_ACCESS_FS_READ_DIR;
	char dir[sizeof(conf->geoip)], *slash;
	struct sandbox_path paths[] = {
		{ "/run/dbus", read | LANDLOCK_ACCESS_FS_RESOLVE_UNIX },
		{ CGROUP, LANDLOCK_ACCESS_FS_READ_DIR },
		{ dir, read },
	};
	size_t n = ARRAY_SIZE(paths) - 1;

	snprintf(dir, sizeof(dir), "%s", conf->geoip);
	slash = strrchr(dir, '/');
	if (slash && slash > dir) {
		*slash = '\0';
		n++;
	}
	sandbox_files(paths, n,
		      LANDLOCK_ACCESS_NET_BIND_TCP |
			      LANDLOCK_ACCESS_NET_CONNECT_TCP |
			      LANDLOCK_ACCESS_NET_BIND_UDP |
			      LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP);
	sandbox_no_capabilities();
}

static void open_maps(void)
{
	host_flows = pin_open_readonly("host_flows");
	lan_flows = pin_open_readonly("lan_flows");
	maps.domains = pin_open_readonly("config/domains");
	maps.records = pin_open_readonly("records");
	maps.strings = pin_open_readonly("strings");
	maps.programs = pin_open_readonly("programs");
	maps.flushes = pin_open_readonly("flushes");
	stats = pin_open_readonly("stats");
	relay_stats = pin_open_readonly("relay_stats");
	lost_before = lost_ever();
}

static void init_tables(void)
{
	tab_init(&by_cookie, 8192, sizeof(uint64_t), sizeof(struct row));
	tab_init(&by_flow, 8192, sizeof(struct flow_key), sizeof(struct row));
	tab_init(&udp_socks, 8192, sizeof(uint64_t), sizeof(int));
	tab_init(&listeners, 1024, sizeof(struct endpoint),
		 sizeof(struct listener));
	tab_init(&listening, 4096, sizeof(uint64_t), sizeof(struct endpoint));
}

static void consume(void)
{
	struct dns_note note;

	ring_buffer__consume(ring);
	while (recv(notes, &note, sizeof(note), MSG_DONTWAIT) == sizeof(note)) {
		ring_buffer__consume(ring);
		on_note(&note);
	}
}

static void on_ready(struct watch *w, uint32_t events)
{
	(void)w;
	consume();
	/* the daemon has ended */
	if (events & (EPOLLHUP | EPOLLERR))
		_exit(0);
}

/* The programs do not wake the monitor for each event. */
static void on_tick(struct timer *t);
static struct timers ticks = { .fire = on_tick };

static void on_tick(struct timer *t)
{
	consume();
	ticks.ms = pages_open() ? 100 : 1000;
	timer_set(&ticks, t);
}

static void on_check(struct timer *t);
static struct timers checks = { .ms = 2000, .fire = on_check };

static void on_check(struct timer *t)
{
	expire();
	tell_lost();
	timer_set(&checks, t);
}

/* The file may have been replaced. */
static void on_minute(struct timer *t);
static struct timers minutes = { .ms = 60000, .fire = on_minute };

static void on_minute(struct timer *t)
{
	geoip_open(conf->geoip);
	timer_set(&minutes, t);
}

static void start_timers(void)
{
	static struct timer tick, check, minute;

	timers_add(&ticks);
	timers_add(&checks);
	timers_add(&minutes);
	on_tick(&tick);
	timer_set(&checks, &check);
	if (conf->geoip[0])
		timer_set(&minutes, &minute);
}

/* Set up everything that is not permitted after confine(). */
static void start(int seen)
{
	static struct watch from_programs, from_relay;
	char at[ENDPOINT_TEXT];

	ring = ring_buffer__new(seen, on_event, NULL, NULL);
	if (!ring)
		die("%s", strerror(errno));
	from_programs = (struct watch){ .fd = ring_buffer__epoll_fd(ring),
					.ready = on_ready };
	from_relay = (struct watch){ .fd = notes, .ready = on_ready };
	pages_start(&conf->monitor.ip, conf->monitor.port, on_open);
	if (!watch_set(&from_programs, EPOLLIN) ||
	    !watch_set(&from_relay, EPOLLIN))
		die("failed to watch descriptors");
	become_user();
	if (conf->geoip[0] && !geoip_open(conf->geoip))
		pr_warn("failed to open %s: %s, GeoIP data unavailable",
			conf->geoip, strerror(errno));
	confine();
	pr_info("listening on http://%s",
		endpoint_text(at, &conf->monitor.ip, conf->monitor.port));
}

static void __noreturn serve(int seen, void (*release)(void))
{
	struct dns_note stale;

	child_detach((int *const[]){ &seen, &notes }, 2, release);
	malloc_trim(0);
	while (recv(notes, &stale, sizeof(stale), MSG_DONTWAIT) > 0)
		;
	loop_init();
	open_maps();
	init_tables();
	start(seen);
	start_timers();
	loop_run();
}

/* seen: the ring buffer */
bool monitor_start(struct child *c, int seen, int from, void (*release)(void))
{
	pid_t pid = child_fork(c);

	if (!pid) {
		notes = from;
		serve(seen, release);
	}
	return pid > 0;
}
