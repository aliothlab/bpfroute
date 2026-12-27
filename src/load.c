// SPDX-License-Identifier: GPL-2.0-or-later
/* What this program keeps in the kernel: loading it, exchanging it for that of
 * another configuration under running traffic, and taking it away.
 */
#define _GNU_SOURCE
#define pr_fmt(fmt) "load: " fmt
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
#include "exits.h"
#include "load.h"
#include "net.h"
#include "records.h"
#include "state.h"
#include "stats.h"
#include "sweep.h"
#include "table.h"
#include "bpf/event.h"
#include "not_ready.skel.h"

#define ACCEPT_LOCAL "/proc/sys/net/ipv4/conf/lo/accept_local"
#define NEXT_DIR PIN_DIR "/next"
#define MAX_PINS 1024

struct bpfroute_bpf *skel;
bool starting = true;
static struct outbound outs[OUT_MAX];
static bool new_place[OUT_MAX];
static char *wanted[MAX_PINS];
static int nwanted;
static int nexchanged;
static struct ring_buffer *wakeups;
static struct bpf_link *udp_iter;
static bool bound, full;
static struct state state;

static bool map_written(const struct bpf_map *map, bool ok)
{
	if (ok)
		return true;
	if (starting)
		die("map %s: %s", bpf_map__name(map), strerror(errno));
	pr_ratelimited(LOG_WARNING, "map %s: failed to update: %s",
		       bpf_map__name(map), strerror(errno));
	return false;
}

bool map_set(struct bpf_map *map, const void *key, const void *value)
{
	return map_written(map, update(bpf_map__fd(map), key, value, BPF_ANY));
}

bool map_publish_data(struct bpf_map *map, const void *key, const void *data,
		      size_t size)
{
	return map_written(map,
			   publish_data(bpf_map__fd(map), key, data, size));
}

/* Unpins what stands in the directory itself; how many there were. */
static int unpin_all(const char *path)
{
	DIR *dir = opendir(path);
	struct dirent *e;
	int n = 0;

	if (!dir)
		return 0;
	while ((e = readdir(dir)))
		if (e->d_type == DT_REG)
			n += !unlinkat(dirfd(dir), e->d_name, 0);
	closedir(dir);
	return n;
}

static void drop_config(const char *path)
{
	unpin_all(path);
	if (rmdir(path) && errno != ENOENT)
		die("%s: %s", path, strerror(errno));
}

/* Pinned maps of another version of this program start empty. */
static void drop_stale_pins(void)
{
	if (state_holds(&state))
		return;
	drop_config(CONFIG_DIR);
	if (unpin_all(PIN_DIR))
		pr_notice(
			"failed to reuse pinned maps: layout changed, flushing flows and addresses");
}

/* The kernel lets go of an unpinned link only later; detaching is immediate. */
static void unpin_link(const char *path)
{
	struct bpf_link *link = NULL;

	if (!access(path, F_OK))
		link = bpf_link__open(path);
	if (link) {
		bpf_link__detach(link);
		bpf_link__destroy(link);
	}
	unlink(path);
}

bool prog_attach(struct bpf_program *prog, int how, int target, const char *fmt,
		 ...)
{
	struct bpf_link *link = NULL;
	char path[128] = LINK_DIR "/";
	va_list ap;
	bool ok;
	int err;

	va_start(ap, fmt);
	vsnprintf(path + strlen(path), sizeof(path) - strlen(path), fmt, ap);
	va_end(ap);
	if (starting) {
		if (nwanted == MAX_PINS)
			die("%s: too many links", path);
		wanted[nwanted] = strdup(strrchr(path, '/') + 1);
		if (!wanted[nwanted++])
			die("out of memory");
	}

	if (!access(path, F_OK))
		link = bpf_link__open(path);
	if (link) {
		ok = !bpf_link__update_program(link, prog);
		bpf_link__destroy(link);
		if (ok) {
			nexchanged++;
			pr_debug("%s: program replaced", path);
			return true;
		}
	}
	unlink(LINK_DIR "/new");
	switch (how) {
	case AT_CGROUP:
		link = bpf_program__attach_cgroup(prog, target);
		break;
	case AT_NETNS:
		link = bpf_program__attach_netns(prog, target);
		break;
	case AT_TCX:
		link = bpf_program__attach_tcx(prog, target, NULL);
		break;
	case AT_LSM:
		link = bpf_program__attach_lsm(prog);
		break;
	case AT_TRACE:
		link = bpf_program__attach_trace(prog);
		break;
	}
	ok = link && !bpf_link__pin(link, LINK_DIR "/new") &&
	     !rename(LINK_DIR "/new", path);
	if (!ok && how != AT_TCX)
		die("%s: %s", path, strerror(errno));
	err = errno;
	if (ok)
		pr_debug("%s: attached", path);
	else
		unpin_link(LINK_DIR "/new");
	bpf_link__destroy(link);
	errno = err;
	return ok;
}

void prog_detach(const char *fmt, ...)
{
	char path[128] = LINK_DIR "/";
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(path + strlen(path), sizeof(path) - strlen(path), fmt, ap);
	va_end(ap);
	unpin_link(path);
}

static void drop_unwanted_links(void)
{
	DIR *dir = opendir(LINK_DIR);
	struct dirent *e;
	char path[300];
	int i;

	if (!dir)
		die(LINK_DIR ": %s", strerror(errno));
	while ((e = readdir(dir))) {
		for (i = 0; i < nwanted && strcmp(wanted[i], e->d_name); i++)
			;
		if (i == nwanted && e->d_name[0] != '.') {
			snprintf(path, sizeof(path), LINK_DIR "/%s", e->d_name);
			unpin_link(path);
			if (strcmp(e->d_name, "not_ready"))
				pr_info("%s: detached", path);
			else
				pr_info("startup finished, accepting outgoing connections");
		}
	}
	closedir(dir);
	pr_info("attached %d links, %d reused", nwanted, nexchanged);
	while (nwanted)
		free(wanted[--nwanted]);
}

static struct exit_routing exit_routing(const struct conf_out *o)
{
	struct exit_routing e = {};

	if (!o->mark)
		return e;
	memcpy(e.name, o->name, sizeof(e.name));
	strcpy(e.oifname, o->oifname);
	e.priority = conf.rule_priority;
	e.mark = o->mark;
	e.table = o->table;
	return e;
}

/* The interface and the table of an outbound are nothing that its programs know. */
static bool same_exit(const struct conf_out *o)
{
	const struct exit_routing is = exit_routing(o);
	__u32 i;

	for (i = 0; i < OUT_MAX; i++)
		if (exits_same(&state.exits[i], &is))
			return true;
	return !o->mark;
}

/* An outbound keeps its place in the list for as long as it has the same name,
 * port, owner and interface, wherever the configuration has it: what the kernel
 * knows of the flows names outbounds by their place. A place that goes to
 * another outbound gets another gen, and what was noted with the one before
 * means nothing from then on, whichever program wrote it.
 */
static void place_outbounds(void)
{
	int names = bpf_obj_get(CONFIG_DIR "/outbound_names");
	int outbounds = bpf_obj_get(CONFIG_DIR "/outbounds");
	struct conf_out placed[OUT_MAX] = {};
	struct outbound was[OUT_MAX] = {};
	char was_names[OUT_MAX][OUT_NAME] = {};
	const struct conf_out *o;
	__u8 to[OUT_MAX];
	__u32 i, j;

	for (i = 0; i < OUT_MAX && names >= 0 && outbounds >= 0; i++) {
		bpf_map_lookup_elem(names, &i, was_names[i]);
		bpf_map_lookup_elem(outbounds, &i, &was[i]);
	}
	if (names >= 0)
		close(names);
	if (outbounds >= 0)
		close(outbounds);

	for (i = 0; i < (__u32)conf.nouts; i++) {
		o = &conf.outs[i];
		for (j = 0; j < OUT_MAX; j++)
			if (!strncmp(was_names[j], o->name, OUT_NAME) &&
			    was[j].port == o->port &&
			    was[j].owned == o->owned &&
			    was[j].owner == o->owner &&
			    was[j].mark == o->mark && same_exit(o))
				break;
		to[i] = j;
		if (j < OUT_MAX)
			placed[j] = *o;
	}
	for (i = 0; i < (__u32)conf.nouts; i++) {
		if (to[i] < OUT_MAX)
			continue;
		for (j = 0; placed[j].name[0]; j++)
			;
		to[i] = j;
		placed[j] = conf.outs[i];
		new_place[j] = true;
	}
	for (i = 0; i < OUT_MAX; i++) {
		new_place[i] |= was_names[i][0] && !placed[i].name[0];
		if (was_names[i][0] && new_place[i])
			outbound_log(
				LOG_INFO, was_names[i],
				"changed, resetting forwarded connections");
		outs[i] = (struct outbound){
			.port = placed[i].port,
			.owned = placed[i].owned,
			.owner = placed[i].owner,
			.gen = was[i].gen + new_place[i],
			.mark = placed[i].mark,
		};
	}
	for (i = 0; i < (__u32)conf.nroutes; i++)
		if (conf.routes[i].out < OUT_MAX)
			conf.routes[i].out = to[conf.routes[i].out];
	memcpy(conf.outs, placed, sizeof(placed));
	conf.nouts = OUT_MAX;
}

/* What belongs to this configuration alone takes the place of what belonged
 * to the one before in one step: whoever opens it finds all of the one or all
 * of the other. The programs that are still attached keep theirs.
 */
static void exchange_maps(void)
{
	struct bpf_map *const maps[] = { skel->maps.outbound_names,
					 skel->maps.outbounds,
					 skel->maps.domains,
					 skel->maps.dns_query_src,
					 skel->maps.frag_verdicts };
	struct bpf_program *const progs[] = { skel->progs.route,
					      skel->progs.expire,
					      skel->progs.silence };
	char path[64];
	unsigned int i;

	drop_config(NEXT_DIR);
	if (mkdir(NEXT_DIR, 0700))
		die(NEXT_DIR ": %s", strerror(errno));
	for (i = 0; i < sizeof(maps) / sizeof(maps[0]); i++) {
		snprintf(path, sizeof(path), NEXT_DIR "/%s",
			 bpf_map__name(maps[i]));
		if (bpf_map__pin(maps[i], path))
			die("%s: %s", path, strerror(errno));
	}
	for (i = 0; i < sizeof(progs) / sizeof(progs[0]); i++) {
		snprintf(path, sizeof(path), NEXT_DIR "/%s",
			 bpf_program__name(progs[i]));
		if (bpf_program__pin(progs[i], path))
			die("%s: %s", path, strerror(errno));
	}
	if (renameat2(AT_FDCWD, NEXT_DIR, AT_FDCWD, CONFIG_DIR,
		      RENAME_EXCHANGE) &&
	    (errno != ENOENT || rename(NEXT_DIR, CONFIG_DIR)))
		die(CONFIG_DIR ": %s", strerror(errno));
	drop_config(NEXT_DIR);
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
	struct routing was = state.now;

	if (!state.before.table)
		state.before = was;
	else if (!same_routing(&was, &state.before) &&
		 !same_routing(&was, &routing))
		net_remove_routing(&was);
	if (same_routing(&state.before, &routing))
		state.before.table = 0;
	state.now = routing;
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
		state.exits[i] = exit_routing(&conf.outs[i]);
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
	net_remove_routing(&state.before);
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

static __u32 at_least_one(size_t n)
{
	return n ? n : 1;
}

static void fill(void)
{
	struct table *t = calloc(1, sizeof(*t));
	__u64 *ports = calloc(1 << 16, sizeof(*ports));
	struct bpf_program *prog;
	__u32 i, p, nports = 0, nexits = 0;
	int nprogs = 0;
	struct lpm4 k4;
	struct lpm6 k6;
	__u16 port;
	__u8 one = 1;

	if (!t || !ports)
		die("out of memory");
	table_build(conf.nets, conf.nnets, t);
	free(conf.nets);
	conf.nets = NULL;
	conf.nnets = 0;
	for (i = 0; i < conf.nports; i++)
		for (p = conf.ports[i].lo; p <= conf.ports[i].hi; p++)
			ports[p] |= conf.ports[i].bits;
	for (p = 0; p < 1 << 16; p++)
		nports += ports[p] != 0;
	for (i = 0; i < (__u32)conf.nouts; i++)
		nexits += conf.outs[i].mark != 0;

	bpf_map__set_max_entries(skel->maps.flow_events, conf.monitor.port ?
								 EVENT_RING :
								 getpagesize());
	bpf_program__set_autoload(skel->progs.sock_release, conf.monitor.port);
	bpf_program__set_autoload(skel->progs.unix_connect, conf.nunixes);
	bpf_program__set_autoload(skel->progs.take_option,
				  conf.nins || conf.resolves);
	if (conf.nunixes)
		hooks_check_connect();
	if (conf.nunits)
		hooks_check_cgroup();
	bpf_map__set_max_entries(skel->maps.by_unix,
				 at_least_one(conf.nunixes));
	bpf_map__set_max_entries(skel->maps.by_uid, at_least_one(conf.nuids));
	bpf_map__set_max_entries(skel->maps.by_gid, at_least_one(conf.ngids));
	bpf_map__set_max_entries(skel->maps.by_proc, at_least_one(conf.nprocs));
	bpf_program__set_autoload(skel->progs.cgroup_mkdir, conf.nunits);
	bpf_program__set_autoload(skel->progs.cgroup_rmdir, conf.nunits);
	bpf_map__set_max_entries(skel->maps.by_unit, at_least_one(conf.nunits));
	bpf_map__set_max_entries(skel->maps.by_cgroup,
				 conf.nunits ? CGROUPS_MAX : 1);
	bpf_map__set_max_entries(skel->maps.by_mac, at_least_one(conf.nmacs));
	bpf_map__set_max_entries(skel->maps.by_inbound,
				 at_least_one(conf.nins));
	bpf_map__set_max_entries(skel->maps.server_ports,
				 at_least_one(conf.nins));
	bpf_map__set_max_entries(skel->maps.exits, nexits ? OUT_MAX : 1);
	bpf_map__set_max_entries(skel->maps.exit_marks, at_least_one(nexits));
	bpf_map__set_max_entries(skel->maps.exit_links, at_least_one(nexits));
	bpf_map__set_max_entries(skel->maps.exit_addrs,
				 at_least_one(nexits * ADDRS_OF_EXIT));
	bpf_map__set_max_entries(skel->maps.by_port, at_least_one(nports));
	bpf_map__set_max_entries(skel->maps.lpm4_pages, t->nlpm4_pages);
	bpf_map__set_max_entries(skel->maps.lpm4, at_least_one(t->nlpm4));
	bpf_map__set_max_entries(skel->maps.lpm6, at_least_one(t->nlpm6));
	if (bpfroute_bpf__load(skel))
		die("BPF program load failed: %s", strerror(errno));
	bpf_object__for_each_program(prog, skel->obj)
		nprogs += bpf_program__autoload(prog);
	pr_info("loaded %d programs", nprogs);

	for (i = 0; i < conf.nuids; i++)
		map_set(skel->maps.by_uid, &conf.uids[i].id,
			&conf.uids[i].bits);
	for (i = 0; i < conf.ngids; i++)
		map_set(skel->maps.by_gid, &conf.gids[i].id,
			&conf.gids[i].bits);
	for (i = 0; i < conf.nprocs; i++)
		map_set(skel->maps.by_proc, &conf.procs[i].name,
			&conf.procs[i].bits);
	for (i = 0; i < conf.nunits; i++)
		map_set(skel->maps.by_unit, &conf.units[i].name,
			&conf.units[i].bits);
	for (i = 0; i < conf.nmacs; i++)
		map_set(skel->maps.by_mac, &conf.macs[i].mac,
			&conf.macs[i].bits);
	for (i = 0; i < conf.nins; i++) {
		map_set(skel->maps.by_inbound, &conf.ins[i].name,
			&conf.ins[i].bits);
		map_set(skel->maps.server_ports, &conf.ins[i].port, &one);
	}
	for (i = 0; i < conf.nunixes; i++)
		map_set(skel->maps.by_unix, &conf.unixes[i].path,
			&conf.unixes[i].bits);
	for (p = 0; p < 1 << 16; p++) {
		port = p;
		if (ports[p])
			map_set(skel->maps.by_port, &port, &ports[p]);
	}
	for (i = 0; i < t->nlpm4_pages; i++)
		map_set(skel->maps.lpm4_pages, &i, &t->lpm4_pages[i]);
	for (i = 0; i < t->nlpm4; i++) {
		k4 = (struct lpm4){ t->lpm4[i].net.len,
				    t->lpm4[i].net.ip.a[3] };
		map_set(skel->maps.lpm4, &k4, &t->lpm4[i].bits);
	}
	for (i = 0; i < t->nlpm6; i++) {
		k6.len = t->lpm6[i].net.len;
		memcpy(k6.addr, &t->lpm6[i].net.ip, sizeof(k6.addr));
		map_set(skel->maps.lpm6, &k6, &t->lpm6[i].bits);
	}
	for (i = 0; i < (__u32)conf.nouts; i++)
		if (conf.outs[i].owned)
			map_set(skel->maps.proxy_uids, &conf.outs[i].owner,
				&one);
	memcpy(skel->bss->lpm4_top, t->lpm4_top, sizeof(t->lpm4_top));
	memcpy(skel->bss->class_bits, t->class_bits, sizeof(t->class_bits));
	memcpy(skel->bss->routes, conf.routes, sizeof(conf.routes));
	memcpy(skel->bss->dns_rules, conf.dns, sizeof(conf.dns));
	free(t->lpm4_pages);
	free(t->lpm4);
	free(t->lpm6);
	free(t);
	free(ports);
}

void prog_release(void)
{
	ring_buffer__free(wakeups);
	bpf_link__destroy(udp_iter);
	bpfroute_bpf__destroy(skel);
}

void prog_load(const char *config)
{
	LIBBPF_OPTS(bpf_object_open_opts, opts, .pin_root_path = PIN_DIR);
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	bool attached = !access(LINK_DIR "/host_egress", F_OK) &&
			state_holds(&state);
	char name[OUT_NAME + 1] = {};
	__u64 netns;
	socklen_t len = sizeof(netns);
	struct config *cfg;
	__u16 port;
	__u8 out;
	__u32 i;

	if (fd < 0 || getsockopt(fd, SOL_SOCKET, SO_NETNS_COOKIE, &netns, &len))
		die("netns cookie: %s", strerror(errno));
	close(fd);

	skel = bpfroute_bpf__open_opts(&opts);
	if (!skel)
		die("failed to load object: %s", strerror(errno));
	drop_stale_pins();
	place_outbounds();
	fill();
	records_init(&(struct record_maps){
		.domains = bpf_map__fd(skel->maps.domains),
		.records = bpf_map__fd(skel->maps.records),
		.strings = bpf_map__fd(skel->maps.strings),
		.programs = bpf_map__fd(skel->maps.programs),
		.numbered = bpf_map__fd(skel->maps.numbered),
		.flushes = bpf_map__fd(skel->maps.flushes) });

	cfg = &skel->bss->cfg;
	cfg->netns = netns;
	cfg->tcp_bits = conf.tcp_bits;
	cfg->udp_bits = conf.udp_bits;
	cfg->saddr_mask = conf.saddr_mask;
	cfg->daddr_mask = conf.daddr_mask;
	cfg->mark_tproxy = conf.mark_tproxy;
	cfg->mark_direct = conf.mark_direct;
	cfg->mark_hijack = conf.mark_hijack;
	cfg->server_uid = conf.server_uid;
	cfg->client_uid = conf.client_uid;
	cfg->monitor = conf.monitor.port != 0;
	cfg->nroutes = conf.nroutes;
	cfg->ndns = conf.ndns;
	while (!cfg->id)
		if (getrandom(&cfg->id, sizeof(cfg->id), 0) < 0)
			die("getrandom: %s", strerror(errno));
	for (i = 0; i < OUT_MAX; i++) {
		memset(name, 0, sizeof(name));
		memcpy(name, conf.outs[i].name, OUT_NAME);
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
	stats_map(bpf_map__fd(skel->maps.relay_stats));
	if (conf.hijacks) {
		dns_in_child(prog_release);
		cfg->relay_port =
			dns_start(attached ? state.relay_port : 0,
				  bpf_map__fd(skel->maps.sock_info),
				  bpf_map__fd(skel->maps.dns_query_src),
				  bpf_map__fd(skel->maps.flushes));
	}

	routing.mark = conf.mark_tproxy;
	routing.priority = conf.rule_priority;
	routing.table = conf.rule_table;
	if (conf.mark_tproxy)
		state.accept_local = accept_local();
	note_routing();
	note_exits();
	state.abi = ABI;
	state.relay_port = cfg->relay_port;
	state.digest = conf.digest;
	if (!realpath(config, state.config))
		die("%s: %s", config, strerror(errno));
	state_write(&state);
	exchange_maps();
	if (!sweep_open(bpf_map__fd(skel->maps.local_addrs)))
		die("map host_flows: %s", strerror(errno));
}

static bool run(struct bpf_link *iter)
{
	int fd = iter ? bpf_iter_create(bpf_link__fd(iter)) : -1;
	char buf[64];

	if (fd < 0) {
		pr_ratelimited(LOG_WARNING,
			       "failed to iterate over sockets: %s",
			       strerror(errno));
		return false;
	}
	while (read(fd, buf, sizeof(buf)) > 0)
		;
	close(fd);
	return true;
}

/* Once. map: whose sockets it goes through, if it does not go through all. */
static bool run_once(struct bpf_program *prog, struct bpf_map *map)
{
	union bpf_iter_link_info info = {};
	LIBBPF_OPTS(bpf_iter_attach_opts, opts);
	struct bpf_link *iter;
	bool ran;

	if (map) {
		info.map.map_fd = bpf_map__fd(map);
		opts.link_info = &info;
		opts.link_info_len = sizeof(info);
	}
	iter = bpf_program__attach_iter(prog, &opts);
	ran = run(iter);
	bpf_link__destroy(iter);
	return ran;
}

static int on_wakeup(void *ctx, void *data, size_t size)
{
	(void)ctx;
	if (size < sizeof(__u32))
		return 0;
	if (*(__u32 *)data == WAKE_FULL)
		full = true;
	else
		bound = true;
	return 0;
}

static void on_wakeups(struct watch *w, uint32_t events)
{
	(void)w;
	(void)events;
	ring_buffer__consume(wakeups);
	if (bound)
		run(udp_iter);
	if (full)
		sweep(true);
	bound = false;
	full = false;
}

/* The monitor hears of every socket that listens. */
bool prog_find_listeners(void)
{
	return run_once(skel->progs.listeners, skel->maps.sock_info);
}

/* The sockets that were there before these programs get their identity, the
 * proxies' are registered.
 */
static void find_sockets(void)
{
	if (!udp_iter)
		udp_iter =
			bpf_program__attach_iter(skel->progs.udp_sockets, NULL);
	if (!run_once(skel->progs.socket_files, NULL) ||
	    !run_once(skel->progs.socket_owners, skel->maps.found) ||
	    !run(udp_iter) || !run_once(skel->progs.tcp_sockets, NULL) ||
	    !prog_find_listeners())
		die("failed to iterate over sockets: %s", strerror(errno));
}

void prog_attach_all(void)
{
	int cgroup = open(CGROUP, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	int ns = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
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
	if (conf.nunits)
		units_find(cgroup);
	prog_attach(skel->progs.sock_create, AT_CGROUP, cgroup, "sock_create");
	find_sockets();
	net_links();
	bpf_object__for_each_program(prog, skel->obj) {
		if (prog == skel->progs.sock_create ||
		    !bpf_program__autoload(prog))
			continue;
		switch (bpf_program__type(prog)) {
		case BPF_PROG_TYPE_SCHED_CLS:
		case BPF_PROG_TYPE_TRACING:
		case BPF_PROG_TYPE_RAW_TRACEPOINT:
			break;
		case BPF_PROG_TYPE_SK_LOOKUP:
			prog_attach(prog, AT_NETNS, ns, "%s",
				    bpf_program__name(prog));
			break;
		case BPF_PROG_TYPE_LSM:
			prog_attach(prog, AT_LSM, 0, "%s",
				    bpf_program__name(prog));
			break;
		default:
			prog_attach(prog, AT_CGROUP, cgroup, "%s",
				    bpf_program__name(prog));
		}
	}
	find_sockets();
	drop_unwanted_links();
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
		unpin_link(path);
		n++;
	}
	if (dir)
		closedir(dir);
	pr_info("detached %u links", n);
	for (i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
		unpin_all(dirs[i]);
		rmdir(dirs[i]);
	}
	routing.table = 0;
	net_remove_routing(&state.now);
	net_remove_routing(&state.before);
	if (state.accept_local == LOCAL_WAS_OFF)
		write_accept_local('0');
	state_remove();
}

/* The sockets that proxies bind from now on, and tables that are full. */
void prog_watch_wakeups(void)
{
	static struct watch woken = { .fd = -1, .ready = on_wakeups };

	wakeups = ring_buffer__new(bpf_map__fd(skel->maps.wakeups), on_wakeup,
				   NULL, NULL);
	if (!wakeups)
		die("ring buffer: %s", strerror(errno));
	woken.fd = ring_buffer__epoll_fd(wakeups);
	if (!watch_set(&woken, EPOLLIN))
		die("ring buffer: %s", strerror(errno));
}
