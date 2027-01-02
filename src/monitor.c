// SPDX-License-Identifier: GPL-2.0-or-later
/* Monitor: reports flows and DNS queries to a web page, as described in
 * doc/monitor.md. Runs as a child of the daemon. It only keeps the ring buffer
 * and the pipe from its parent, and drops all privileges and access to the file
 * system before accepting connections.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "monitor: " __VA_ARGS__
#include <errno.h>
#include <malloc.h>
#include <signal.h>
#include <stdio.h>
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
#include "history.h"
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

/* A flow that is open. dir: as tracked by the kernel. silent: reported as ended,
 * but may become active again.
 */
struct row {
	__u64 cookie;
	struct event *event;
	__u8 dir;
	bool silent;
};

struct listener {
	__u32 pid, sockets;
	struct program program;
};

static struct ring_buffer *ring;
static int notes = -1, host_flows = -1, lan_flows = -1;
static struct record_maps maps;
static int stats = -1, relay_stats = -1;
static struct tab by_cookie, by_flow, udp_socks, listeners, listening;
static __u32 next_id = 1;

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

/* src must be set for machine, and flags for if_lan. */
static void set_interface(struct shown *s, __u32 ifindex,
			  char name[IF_NAMESIZE])
{
	/* empty if the interface no longer exists */
	name[0] = '\0';
	if (ifindex)
		if_indextoname(ifindex, name);
	s->texts[TEXT_IF] = name;
	if (s->facts.flags & EVENT_FROM_LAN)
		s->texts[TEXT_MACHINE] = machine_of(&s->facts.src);
}

static void set_program(struct shown *s, __u32 pid, const struct program *p)
{
	s->facts.pid = pid;
	s->texts[TEXT_PROC] = p->proc;
	s->texts[TEXT_UNIT] = service_of(p->cgroup);
}

/* A device behind an inbound. name: for the name of the inbound */
static void set_origin(struct shown *s, const struct origin *o,
		       char name[INBOUND_NAME + 1])
{
	memcpy(&s->facts.src, o->addr, sizeof(s->facts.src));
	memcpy(name, o->inbound, INBOUND_NAME);
	name[INBOUND_NAME] = '\0';
	s->texts[TEXT_INBOUND] = name;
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

static void end_row(struct tab *t, const void *key)
{
	struct row *r = tab_get(t, key);

	if (!r)
		return;
	if (!r->silent)
		event_show_end(event_id(r->event));
	if (t == &by_flow && r->cookie)
		count(&udp_socks, &r->cookie, -1);
	event_put(r->event);
	memset(r, 0, sizeof(*r));
	tab_del(t, key);
}

/* Outgoing TCP connections are identified by their socket, all others by their
 * flow.
 */
static struct row *begin_row(const struct flow_event *s, enum direction dir)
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
	r->cookie = s->cookie;
	r->dir = dir;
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

/* Show a flow. who: the program of an incoming connection, or NULL if unknown.
 * Connections of devices behind an inbound are sent from local sockets and end
 * when the socket does. Only the event attributes them to the device.
 */
static void begin(const struct flow_event *e, enum direction dir,
		  const struct listener *who)
{
	bool in = dir == DIR_IN, device = !in && e->flags & EVENT_DEVICE;
	char ifname[IF_NAMESIZE], inbound[INBOUND_NAME + 1];
	struct shown s = { .facts = { .src = e->key.saddr,
				      .ndst = 1,
				      .sport = e->key.sport,
				      .dport = e->key.dport,
				      .proto = e->key.proto,
				      .dir = device ? DIR_LAN : dir,
				      .out = e->out,
				      .rule = e->rule,
				      .flags = e->flags,
				      .resolver = !in && resolver(e) },
			   .dst = { e->key.daddr } };
	struct row *row;

	if (device) {
		set_origin(&s, &e->origin, inbound);
		s.facts.sport = e->origin.port;
		s.facts.device = e->process;
	} else if (dir == DIR_LAN) {
		memcpy(&s.facts.device, e->mac.a, sizeof(e->mac.a));
		s.facts.flags |= EVENT_FROM_LAN;
	} else if (who) {
		set_program(&s, who->pid, &who->program);
	}
	set_interface(&s, in ? e->ifindex : e->key.ifindex, ifname);
	s.texts[TEXT_NAME] = in ? NULL : name_of(e);
	if (!in && e->out >= OUT_MAX) {
		/* rejected */
		event_put(event_show(SHOWN_BEGIN, next_id, &s));
		event_show_end(next_id++);
		return;
	}
	row = begin_row(e, dir);
	row->event = event_show(SHOWN_BEGIN, next_id++, &s);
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
static void begin_inbound(const struct flow_event *e)
{
	const struct listener datagram = { .pid = e->pid,
					   .program = e->program };

	if (e->key.proto == IPPROTO_TCP)
		begin(e, DIR_IN, listener_of(&e->key));
	else
		begin(e, DIR_IN, e->flags & EVENT_DEVICE ? NULL : &datagram);
}

static void end(const struct flow_event *e)
{
	if (e->cookie) {
		end_listening(e->cookie);
		end_socket(e->cookie);
	} else {
		end_row(&by_flow, &e->key);
	}
}

static int on_event(void *ctx, void *data, size_t size)
{
	struct listener who;
	struct flow_event e;

	(void)ctx;
	if (size < sizeof(e))
		return 0;
	memcpy(&e, data, sizeof(e));
	if (!(e.flags & EVENT_DEVICE))
		e.program.proc[PROC_NAME - 1] = '\0';
	switch (e.what) {
	case EVENT_HOST:
		who = (struct listener){ .pid = e.pid, .program = e.program };
		begin(&e, DIR_OUT, &who);
		break;
	case EVENT_LAN:
		begin(&e, DIR_LAN, NULL);
		break;
	case EVENT_INBOUND:
		begin_inbound(&e);
		break;
	case EVENT_CLOSED:
		end(&e);
		break;
	case EVENT_LISTEN:
		begin_listening(&e);
		break;
	default:
		break;
	}
	return 0;
}

/* Show a response of the relay. */
static void on_note(struct dns_note *n)
{
	char ifname[IF_NAMESIZE], inbound[INBOUND_NAME + 1];
	bool lan = from_device(&n->query);
	struct shown s = {
		.facts = { .src = n->client,
			   .dir = lan ? DIR_LAN : DIR_OUT,
			   .out = n->out,
			   .ndst = n->nips,
			   .qtype = n->qtype,
			   .rcode = n->rcode,
			   .cached = n->cached,
			   .flags = n->query.ifindex ? EVENT_FROM_LAN : 0 },
		.texts[TEXT_NAME] = n->name[0] ? n->name : "."
	};

	memcpy(s.dst, n->ips, sizeof(s.dst));
	if (lan)
		s.facts.device = n->query.noted.source;
	if (n->query.device)
		set_origin(&s, &n->query.origin, inbound);
	else if (!lan)
		set_program(&s, PROCESS_PID(n->query.noted.source),
			    &n->query.program);
	set_interface(&s, n->query.ifindex, ifname);
	event_put(event_show(SHOWN_QUERY, 0, &s));
}

/* A flow that is active again gets a new id. */
static void set_silent(struct row *r, bool silent)
{
	struct event *was = r->event;

	r->silent = silent;
	if (silent) {
		event_show_end(event_id(was));
		return;
	}
	r->event = event_show_again(was, next_id++);
	event_put(was);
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
		       (key.proto == IPPROTO_UDP &&
			(int32_t)((uint32_t)t.tv_sec -
				  NOTED_SEEN(f.noted.state)) > UDP_IDLE);
		if (over)
			end_row(&by_flow, &key);
		else if (!!(bits & FLOW_SILENT) != r->silent)
			set_silent(r, !r->silent);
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
		time_of_day(), lost);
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
	unsigned int i;

	for (i = 0; i < t->cap; i++) {
		r = tab_val(t, i);
		if (t->used[i] && !r->silent && !event_in_history(r->event))
			event_send(p, r->event);
	}
}

static void send_hello(struct page *p)
{
	char host[64] = "";
	struct js j = { .n = 0 };

	gethostname(host, sizeof(host) - 1);
	jraw(&j, "data: {\"t\":\"hello\"");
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
	history_send(p);
	if (lost)
		page_send(p, line, lost_line(line, sizeof(line)));
}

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

	child_detach("bpfroute-mon", (int *const[]){ &seen, &notes }, 2,
		     release);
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
