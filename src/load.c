// SPDX-License-Identifier: GPL-2.0-or-later
/* What this program keeps in the kernel: loading it, exchanging it for that of
 * another configuration under running traffic, and taking it away.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "load: " __VA_ARGS__
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "conf.h"
#include "dns.h"
#include "exits.h"
#include "fault.h"
#include "fill.h"
#include "link.h"
#include "load.h"
#include "map.h"
#include "net.h"
#include "parse.h"
#include "pin.h"
#include "place.h"
#include "records.h"
#include "relay.h"
#include "routing.h"
#include "sockets.h"
#include "state.h"
#include "stats.h"
#include "sweep.h"
#include "units.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "not_ready.skel.h"

#define ACCEPT_LOCAL "/proc/sys/net/ipv4/conf/lo/accept_local"
#define NEXT_DIR PIN_DIR "/next"

static struct outbound outs[OUT_MAX];
static struct state state;

/* Pinned maps of another version of this program start empty. */
static void drop_stale_pins(void)
{
	if (state_holds(&state))
		return;
	pin_remove_dir(CONFIG_DIR);
	if (pin_clear(PIN_DIR))
		pr_notice(
			"failed to reuse pinned maps: layout changed, flushing flows and addresses");
}

/* What belongs to this configuration alone takes the place of what belonged
 * to the one before in one step: whoever opens it finds all of the one or all
 * of the other. The programs that are still attached keep theirs.
 */
static void exchange_maps(void)
{
	struct bpf_map *const maps[] = {
		skel->maps.outbound_names, skel->maps.outbounds,
		skel->maps.domains,	   skel->maps.dns_query_src,
		skel->maps.frag_verdicts,  skel->maps.proxy_socks,
		skel->maps.exits
	};
	struct bpf_program *const progs[] = { skel->progs.route,
					      skel->progs.expire,
					      skel->progs.silence };
	char path[64];
	unsigned int i;

	pin_remove_dir(NEXT_DIR);
	if (mkdir(NEXT_DIR, 0700))
		die(NEXT_DIR ": %s", strerror(errno));
	for (i = 0; i < ARRAY_SIZE(maps); i++) {
		snprintf(path, sizeof(path), NEXT_DIR "/%s",
			 bpf_map__name(maps[i]));
		if (bpf_map__pin(maps[i], path))
			die("%s: %s", path, strerror(errno));
	}
	for (i = 0; i < ARRAY_SIZE(progs); i++) {
		snprintf(path, sizeof(path), NEXT_DIR "/%s",
			 bpf_program__name(progs[i]));
		if (bpf_program__pin(progs[i], path))
			die("%s: %s", path, strerror(errno));
	}
	if (renameat2(AT_FDCWD, NEXT_DIR, AT_FDCWD, CONFIG_DIR,
		      RENAME_EXCHANGE) &&
	    (errno != ENOENT || rename(NEXT_DIR, CONFIG_DIR)))
		die(CONFIG_DIR ": %s", strerror(errno));
	pin_remove_dir(NEXT_DIR);
}

static bool same_routing(const struct routing *a, const struct routing *b)
{
	return a->mark == b->mark && a->priority == b->priority &&
	       a->table == b->table;
}

/* The rule that the attached programs need goes when they are gone. If the
 * run before got no further than this, they are of the run before that.
 */
static void note_routing(void)
{
	struct routing was = state.now, now = { .mark = conf->mark_tproxy,
						.priority = conf->rule_priority,
						.table = conf->rule_table };

	routing_set(&now, ~0U);
	if (!state.before.table)
		state.before = was;
	else if (!same_routing(&was, &state.before) &&
		 !same_routing(&was, &now))
		routing_remove(&was);
	if (same_routing(&state.before, &now))
		state.before.table = 0;
	state.now = now;
}

/* the same for those of the outbounds */
static void note_exits(void)
{
	struct exit_routing was[OUT_MAX];
	bool any = false;
	__u32 i;

	memcpy(was, state.exits, sizeof(was));
	for (i = 0; i < OUT_MAX; i++) {
		any |= state.exits_before[i].mark;
		state.exits[i] = exit_routing(&conf->outs[i]);
		if (state.exits[i].mark)
			state.exits[i].gen = outs[i].gen;
	}
	if (!any)
		memcpy(state.exits_before, was, sizeof(was));
	exits_set(state.exits, state.exits_before);
	if (any)
		exits_forget(was);
}

static void drop_routing_before(void)
{
	routing_remove(&state.before);
	exits_replaced();
	state.before = (struct routing){};
	memset(state.exits_before, 0, sizeof(state.exits_before));
	state_write(&state);
}

static void write_accept_local(char value)
{
	int fd = open(ACCEPT_LOCAL, O_WRONLY | O_CLOEXEC);

	if (fd < 0 || write(fd, &value, 1) != 1)
		pr_warn(ACCEPT_LOCAL ": failed to set to %c: %s", value,
			strerror(errno));
	else
		pr_info(ACCEPT_LOCAL ": set to %c", value);
	if (fd >= 0)
		close(fd);
}

/* 1 on lo lets the proxies' answers in: they come from lo with the addresses
 * of this host's own interfaces as their source.
 */
static __u8 accept_local(void)
{
	int fd = open(ACCEPT_LOCAL, O_RDONLY | O_CLOEXEC);
	char value = '0';

	if (fd < 0 || read(fd, &value, 1) != 1)
		die(ACCEPT_LOCAL ": %s", strerror(errno));
	close(fd);
	if (value != '1')
		write_accept_local('1');
	if (state.accept_local != LOCAL_UNTOUCHED)
		return state.accept_local;
	return value == '1' ? LOCAL_WAS_ON : LOCAL_WAS_OFF;
}

/* Nothing is attached yet: until everything is, or for as long as that fails,
 * one small program keeps this host from starting connections.
 */
static void block_host(void)
{
	int cgroup = open(CGROUP, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	struct not_ready_bpf *not_ready = not_ready_bpf__open_and_load();
	struct bpf_link *link;

	if (cgroup < 0 || !not_ready)
		die("not_ready: %s", strerror(errno));
	link = bpf_program__attach_cgroup(not_ready->progs.not_ready, cgroup);
	if (!link || bpf_link__pin(link, LINK_DIR "/not_ready"))
		die(LINK_DIR "/not_ready: %s", strerror(errno));
	bpf_link__destroy(link);
	close(cgroup);
	not_ready_bpf__destroy(not_ready);
}

/* What a run before left goes on from here. What was noted and has served its
 * time goes at once: if this configuration turns out to be bad, no daemon stays
 * to see to it.
 */
void prog_recover(void)
{
	if (mkdir(LINK_DIR, 0700) && errno != EEXIST)
		die(LINK_DIR ": %s", strerror(errno));
	state = state_read();
	if (state_holds(&state) && sweep_open(-1))
		sweep(false);
}

void prog_block_until_ready(const char *config)
{
	if (!access(LINK_DIR "/not_ready", F_OK)) {
		pr_info("still rejecting outgoing connections until startup is finished");
	} else if (!access(LINK_DIR "/host_egress", F_OK) &&
		   state_holds(&state)) {
		pr_info("recovered links from previous run, programs still attached");
	} else if (conf_not_ready_reject(config)) {
		block_host();
		pr_info("rejecting outgoing connections until startup is finished");
	} else {
		pr_info("not-ready not configured, outgoing connections not routed until startup is finished");
	}
}

void prog_release(void)
{
	sockets_release();
	bpfroute_bpf__destroy(skel);
}

static __u64 netns_cookie(void)
{
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	__u64 netns;
	socklen_t len = sizeof(netns);

	if (fd < 0 || getsockopt(fd, SOL_SOCKET, SO_NETNS_COOKIE, &netns, &len))
		die("netns cookie: %s", strerror(errno));
	close(fd);
	return netns;
}

static void fill_config(struct config *cfg)
{
	cfg->netns = netns_cookie();
	cfg->tcp_bits = conf->tcp_bits;
	cfg->udp_bits = conf->udp_bits;
	cfg->stun_bits = conf->stun_bits & ~conf->udp_bits;
	cfg->saddr_mask = conf->saddr_mask;
	cfg->daddr_mask = conf->daddr_mask;
	cfg->mark_tproxy = conf->mark_tproxy;
	cfg->mark_direct = conf->mark_direct;
	cfg->mark_hijack = conf->mark_hijack;
	cfg->server_uid = conf->server_uid;
	cfg->client_uid = conf->client_uid;
	cfg->monitor = conf->monitor.port != 0;
	cfg->nroutes = conf->nroutes;
	cfg->ndns = conf->ndns;
	while (!cfg->id)
		if (getrandom(&cfg->id, sizeof(cfg->id), 0) < 0)
			die("getrandom: %s", strerror(errno));
}

static void fill_outbounds(struct config *cfg)
{
	char name[OUT_NAME + 1];
	__u16 port;
	__u8 out;
	__u32 i;

	for (i = 0; i < OUT_MAX; i++) {
		memset(name, 0, sizeof(name));
		memcpy(name, conf->outs[i].name, OUT_NAME);
		map_set(skel->maps.outbound_names, &i, name);
		map_set(skel->maps.outbounds, &i, &outs[i]);
		port = outs[i].port;
		out = i;
		if (port)
			map_set(skel->maps.proxy_ports, &port, &out);
		if (outs[i].mark) {
			map_set(skel->maps.exit_marks, &outs[i].mark, &out);
			cfg->exits = 1;
		}
	}
}

/* What the next start goes by. */
static void note_state(const char *config, __u16 relay_port)
{
	if (conf->mark_tproxy)
		state.accept_local = accept_local();
	note_routing();
	note_exits();
	state.abi = ABI;
	state.relay_port = relay_port;
	state.digest = conf->digest;
	if (!realpath(config, state.config))
		die("%s: %s", config, strerror(errno));
	state_write(&state);
}

void prog_load(struct conf *c, const char *config)
{
	LIBBPF_OPTS(bpf_object_open_opts, opts, .pin_root_path = PIN_DIR);
	bool attached = !access(LINK_DIR "/host_egress", F_OK) &&
			state_holds(&state);
	struct config *cfg;

	skel = bpfroute_bpf__open_opts(&opts);
	if (!skel)
		die("failed to load object: %s", strerror(errno));
	drop_stale_pins();
	place_outbounds(c, state.exits, outs);
	fill_load(c);
	records_init(&(struct record_maps){
		.domains = bpf_map__fd(skel->maps.domains),
		.records = bpf_map__fd(skel->maps.records),
		.strings = bpf_map__fd(skel->maps.strings),
		.programs = bpf_map__fd(skel->maps.programs),
		.numbered = bpf_map__fd(skel->maps.numbered),
		.flushes = bpf_map__fd(skel->maps.flushes) });

	cfg = &skel->bss->cfg;
	fill_config(cfg);
	fill_outbounds(cfg);
	stats_map(bpf_map__fd(skel->maps.relay_stats));
	fault_maps(bpf_map__fd(skel->maps.outbounds),
		   bpf_map__fd(skel->maps.proxy_socks),
		   bpf_map__fd(skel->maps.exits));
	if (conf->hijacks) {
		relay_init(bpf_map__fd(skel->maps.sock_info),
			   bpf_map__fd(skel->maps.dns_query_src));
		cfg->relay_port = dns_start(attached ? state.relay_port : 0,
					    bpf_map__fd(skel->maps.flushes),
					    prog_release);
	}

	note_state(config, cfg->relay_port);
	exchange_maps();
	if (!sweep_open(bpf_map__fd(skel->maps.local_addrs)))
		die("map host_flows: %s", strerror(errno));
}

void prog_attach_all(void)
{
	int cgroup = open(CGROUP, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	int ns = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
	enum bpf_prog_type type;
	struct bpf_program *prog;

	if (cgroup < 0 || ns < 0)
		die(CGROUP ": %s", strerror(errno));
	net_addrs();
	/* unit() has to be known when a socket gets its identity. From
	 * sock_create on every new one does, so what is found next is all that
	 * is older. The other programs need that, and the proxies' sockets;
	 * once more afterwards for what was bound, and what was being made,
	 * meanwhile
	 */
	if (conf->nunits)
		units_find(cgroup);
	link_attach(skel->progs.sock_create, AT_CGROUP, cgroup, "sock_create");
	sockets_find();
	net_links();
	bpf_object__for_each_program(prog, skel->obj) {
		if (prog == skel->progs.sock_create ||
		    !bpf_program__autoload(prog))
			continue;
		type = bpf_program__type(prog);
		if (type == BPF_PROG_TYPE_SCHED_CLS ||
		    type == BPF_PROG_TYPE_TRACING ||
		    type == BPF_PROG_TYPE_RAW_TRACEPOINT)
			continue;
		if (type == BPF_PROG_TYPE_SK_LOOKUP)
			link_attach(prog, AT_NETNS, ns, "%s",
				    bpf_program__name(prog));
		else if (type == BPF_PROG_TYPE_LSM)
			link_attach(prog, AT_LSM, 0, "%s",
				    bpf_program__name(prog));
		else
			link_attach(prog, AT_CGROUP, cgroup, "%s",
				    bpf_program__name(prog));
	}
	sockets_find();
	link_finish();
	drop_routing_before();
	close(cgroup);
	close(ns);
}

void prog_unload(void)
{
	static const char *const dirs[] = { LINK_DIR, CONFIG_DIR, NEXT_DIR,
					    PIN_DIR };
	DIR *dir = opendir(LINK_DIR);
	struct dirent *e;
	char path[300];
	unsigned int i, n = 0;

	/* while the programs still hold back what has no other way */
	exits_remove();
	while (dir && (e = readdir(dir))) {
		snprintf(path, sizeof(path), LINK_DIR "/%s", e->d_name);
		if (e->d_type != DT_REG)
			continue;
		link_unpin(path);
		n++;
	}
	if (dir)
		closedir(dir);
	pr_info("detached %u links", n);
	for (i = 0; i < ARRAY_SIZE(dirs); i++) {
		pin_clear(dirs[i]);
		rmdir(dirs[i]);
	}
	routing_set(&(struct routing){}, ~0U);
	routing_remove(&state.now);
	routing_remove(&state.before);
	if (state.accept_local == LOCAL_WAS_OFF)
		write_accept_local('0');
	state_remove();
}
