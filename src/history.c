// SPDX-License-Identifier: GPL-2.0-or-later
/* The latest events, see history.h. They are kept in a compact form, and written
 * as JSON only when a page receives them.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "monitor: " __VA_ARGS__
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <netinet/in.h>
#include "address.h"
#include "conf.h"
#include "geoip.h"
#include "history.h"
#include "json.h"
#include "pages.h"
#include "bpf/event.h"
#include "lib/compiler.h"
#include "lib/log.h"

#define EVENTS_MAX 8000
#define EVENTS_BYTES (1024 * 1024)

/* tail: the addresses dst, and the strings, each terminated by a zero. Without
 * facts for SHOWN_END.
 */
struct event {
	double since;
	__u32 users;
	__u32 id;
	__u16 size;
	__u8 type;
	struct facts facts;
	char tail[];
};

static struct event *events[EVENTS_MAX];
static int oldest, nevents;
static size_t bytes;

double time_of_day(void)
{
	struct timespec t;

	clock_gettime(CLOCK_REALTIME, &t);
	return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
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
	static const char *const names[] = {
		[IPPROTO_TCP] = "tcp",	       [IPPROTO_UDP] = "udp",
		[IPPROTO_ICMP] = "icmp",       [IPPROTO_ICMPV6] = "icmpv6",
		[IPPROTO_IGMP] = "igmp",       [IPPROTO_SCTP] = "sctp",
		[IPPROTO_DCCP] = "dccp",       [IPPROTO_GRE] = "gre",
		[IPPROTO_UDPLITE] = "udplite",
	};

	if (proto < (int)ARRAY_SIZE(names) && names[proto])
		return names[proto];
	snprintf(buf, n, "ip/%d", proto);
	return buf;
}

static bool has_ports(int proto)
{
	return proto == IPPROTO_TCP || proto == IPPROTO_UDP ||
	       proto == IPPROTO_SCTP || proto == IPPROTO_DCCP ||
	       proto == IPPROTO_UDPLITE;
}

/* the local process or the device */
static void jwho(struct js *j, const struct facts *f,
		 const char *const texts[TEXTS])
{
	const char *device = f->device ? device_str(f->device) : NULL;

	jtext(j, "proc", texts[TEXT_PROC]);
	jnum(j, "pid", f->pid, f->pid);
	jtext(j, "unit", texts[TEXT_UNIT]);
	jtext(j, "if", texts[TEXT_IF]);
	if (texts[TEXT_IF][0])
		jbool(j, "if_lan", f->flags & EVENT_FROM_LAN);
	else
		jtext(j, "if_lan", NULL);
	jtext(j, "mac", DEVICE_IS_MAC(f->device) ? device : NULL);
	jtext(j, "device", device);
	jtext(j, "inbound", texts[TEXT_INBOUND]);
	jtext(j, "machine", texts[TEXT_MACHINE]);
}

static void write_begin(struct js *j, const struct facts *f,
			const struct ip *dst, const char *const texts[TEXTS])
{
	static const char *const dirs[] = { "out", "in", "lan" };
	bool ports = has_ports(f->proto), in = f->dir == DIR_IN;
	char proto[16];

	jtext(j, "dir", dirs[f->dir]);
	jtext(j, "proto", proto_name(f->proto, proto, sizeof(proto)));
	jaddr(j, "src", &f->src);
	jnum(j, "sport", ports && f->sport, ntohs(f->sport));
	jaddr(j, "dst", dst);
	jnum(j, "dport", ports, ntohs(f->dport));
	jwho(j, f, texts);
	jnum(j, "out", !in, f->out);
	jtext(j, "rule",
	      !in && f->rule < conf->nroutes ? conf->route_text[f->rule] :
					       NULL);
	jtext(j, "name", texts[TEXT_NAME]);
	jbool(j, "proxy", f->flags & EVENT_PROXY);
	jbool(j, "relay", f->flags & EVENT_FORCED);
	jbool(j, "resolver", f->resolver);
	jgeo(j, "src_geo", &f->src);
	jgeo(j, "dst_geo", dst);
}

static void write_query(struct js *j, const struct facts *f,
			const struct ip *ips, const char *const texts[TEXTS])
{
	static const struct ip none;
	int i;

	jtext(j, "dir", f->dir == DIR_LAN ? "lan" : "out");
	jaddr(j, "src", &f->src);
	jwho(j, f, texts);
	jtext(j, "name", texts[TEXT_NAME]);
	jnum(j, "qtype", true, f->qtype);
	jnum(j, "rcode", true, f->rcode);
	jraw(j, ",\"ips\":[");
	for (i = 0; i < f->ndst; i++) {
		jraw(j, i ? "," : "");
		jstr(j, ip_str(&ips[i]));
	}
	jraw(j, "]");
	jgeo(j, "geo", f->ndst ? ips : &none);
	jnum(j, "out", true, f->out);
	jbool(j, "cached", f->cached);
}

/* Write the event as a line of the stream. */
static void write_event(struct js *j, const struct event *e)
{
	static const char *const types[] = { "begin", "end", "dns" };
	struct ip dst[DNS_NOTE_IPS];
	const char *texts[TEXTS], *at;
	int i;

	*j = (struct js){};
	jraw(j, "data: {\"t\":\"%s\"", types[e->type]);
	if (e->type != SHOWN_QUERY)
		jnum(j, "id", true, e->id);
	jraw(j, ",\"ts\":%.3f", e->since);
	if (e->type != SHOWN_END) {
		at = e->tail + e->facts.ndst * sizeof(*dst);
		memcpy(dst, e->tail, at - e->tail);
		for (i = 0; i < TEXTS; i++, at += strlen(at) + 1)
			texts[i] = at;
		(e->type == SHOWN_BEGIN ? write_begin : write_query)(
			j, &e->facts, dst, texts);
	}
	jraw(j, "}\n\n");
}

void event_send(struct page *p, const struct event *e)
{
	struct js j;

	write_event(&j, e);
	if (!j.cut)
		page_send(p, j.b, j.n);
}

void event_put(struct event *e)
{
	if (e && !--e->users)
		free(e);
}

bool event_in_history(const struct event *e)
{
	return e->users > 1;
}

__u32 event_id(const struct event *e)
{
	return e->id;
}

static struct event *event_new(size_t size)
{
	struct event *e = calloc(1, size);

	if (!e)
		die("out of memory");
	e->since = time_of_day();
	e->size = size;
	return e;
}

static void event_add(struct event *e)
{
	struct js j;

	if (pages_open()) {
		write_event(&j, e);
		if (!j.cut)
			pages_send(j.b, j.n);
	}
	while (nevents == EVENTS_MAX ||
	       (nevents && bytes + e->size > EVENTS_BYTES)) {
		bytes -= events[oldest]->size;
		event_put(events[oldest]);
		oldest = (oldest + 1) % EVENTS_MAX;
		nevents--;
	}
	e->users++;
	bytes += e->size;
	events[(oldest + nevents++) % EVENTS_MAX] = e;
}

struct event *event_show(enum shown_type type, __u32 id, const struct shown *s)
{
	size_t size = s->facts.ndst * sizeof(*s->dst);
	struct event *e;
	char *at;
	int i;

	for (i = 0; i < TEXTS; i++)
		size += (s->texts[i] ? strlen(s->texts[i]) : 0) + 1;
	e = event_new(sizeof(*e) + size);
	e->type = type;
	e->id = id;
	e->facts = s->facts;
	e->users = 1;
	at = mempcpy(e->tail, s->dst, s->facts.ndst * sizeof(*s->dst));
	for (i = 0; i < TEXTS; i++)
		at = stpcpy(at, s->texts[i] ?: "") + 1;
	event_add(e);
	return e;
}

void event_show_end(__u32 id)
{
	struct event *e = event_new(offsetof(struct event, facts));

	e->type = SHOWN_END;
	e->id = id;
	event_add(e);
}

struct event *event_show_again(const struct event *e, __u32 id)
{
	struct event *copy = event_new(e->size);

	memcpy(copy, e, e->size);
	copy->id = id;
	copy->users = 1;
	event_add(copy);
	return copy;
}

void history_send(struct page *p)
{
	int i;

	for (i = 0; i < nevents; i++)
		event_send(p, events[(oldest + i) % EVENTS_MAX]);
}
