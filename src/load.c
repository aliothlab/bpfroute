// SPDX-License-Identifier: GPL-2.0-only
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
#include <sys/file.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "load.h"
#include "lru.h"
#include "net.h"
#include "stats.h"
#include "table.h"
#include "shut.skel.h"

#define ACCEPT_LOCAL "/proc/sys/net/ipv4/conf/lo/accept_local"
#define NEXT_DIR PIN_DIR "/next"
#define MAX_PINS 1024

enum { LOCAL_UNTOUCHED, LOCAL_WAS_OFF, LOCAL_WAS_ON };

struct bpfroute_bpf *skel;
bool starting = true;
static struct outbound outs[OUT_MAX];
static bool new_place[OUT_MAX];
static char *wanted[MAX_PINS];
static int nwanted;
static int nexchanged;
static struct ring_buffer *binds;
static struct bpf_link *udp_iter;
static bool bound;

static bool map_written(const struct bpf_map *map, bool ok)
{
	if (ok)
		return true;
	if (starting)
		die("map %s: %s", bpf_map__name(map), strerror(errno));
	pr_warn_ratelimited("map %s: %s", bpf_map__name(map), strerror(errno));
	return false;
}

bool set(struct bpf_map *map, const void *key, const void *value)
{
	return map_written(map, !bpf_map_update_elem(bpf_map__fd(map), key,
						     value, BPF_ANY));
}

bool map_publish_data(struct bpf_map *map, const void *key, const void *data,
		      size_t size)
{
	return map_written(map,
			   publish_data(bpf_map__fd(map), key, data, size));
}

/* What a run of this program, of any version, left in the system. */
struct about about(__u32 which)
{
	int fd = bpf_obj_get(PIN_DIR "/about");
	struct bpf_map_info info = {};
	__u32 len = sizeof(info);
	struct about a = {};

	if (fd < 0)
		return a;
	if (!bpf_obj_get_info_by_fd(fd, &info, &len) &&
	    info.value_size == sizeof(a))
		bpf_map_lookup_elem(fd, &which, &a);
	close(fd);
	return a;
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
static void drop_stale_pins(const struct about *was)
{
	if (was->abi == ABI)
		return;
	drop_config(CONFIG_DIR);
	if (unpin_all(PIN_DIR))
		pr_notice(
			"what another version of this program kept in the kernel is dropped: flows and addresses are learnt anew");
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

bool attach(struct bpf_program *prog, int how, int target, const char *fmt, ...)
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
			die("%s: too many attachments", path);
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
			pr_debug("%s: program exchanged", path);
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

void drop_link(const char *fmt, ...)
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
			if (strcmp(e->d_name, "shut"))
				pr_info("%s: detached, no longer needed", path);
			else
				pr_info("this host may start connections again");
		}
	}
	closedir(dir);
	pr_info("attached in %d places, %d of them taken over from the run before",
		nwanted, nexchanged);
	while (nwanted)
		free(wanted[--nwanted]);
}

/* An outbound keeps its place in the list for as long as it has the same name,
 * port and owner, wherever the configuration has it: what the kernel knows of
 * the flows names outbounds by their place. A place that goes to another
 * outbound gets another gen, and what was noted with the one before means
 * nothing from then on, whichever program wrote it.
 */
static void place_outbounds(void)
{
	int names = bpf_obj_get(CONFIG_DIR "/names");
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
			    was[j].owner == o->owner)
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
			pr_info("outbound %.*s is no longer what it was: guests' connections through it are reset",
				OUT_NAME, was_names[i]);
		outs[i] = (struct outbound){
			.port = placed[i].port,
			.owned = placed[i].owned,
			.owner = placed[i].owner,
			.gen = was[i].gen + new_place[i],
		};
	}
	for (i = 0; i < (__u32)conf.nroutes; i++)
		if (conf.routes[i].out < OUT_MAX)
			conf.routes[i].out = to[conf.routes[i].out];
	memcpy(conf.outs, placed, sizeof(placed));
	conf.nouts = OUT_MAX;
}

/* An address recorded for a name keeps the conditions that still name the
 * same domains, wherever they now stand. The records of the configuration
 * before stay as they are, for its programs.
 */
static void carry_map(const char *name, struct bpf_map *map, const __u8 *to)
{
	struct addr_domains old, kept;
	struct domain_key key, next;
	char path[64];
	bool more;
	int fd, i;

	snprintf(path, sizeof(path), CONFIG_DIR "/%s", name);
	fd = bpf_obj_get(path);
	if (fd < 0)
		return;
	more = !bpf_map_get_next_key(fd, NULL, &key);
	while (more) {
		more = !bpf_map_get_next_key(fd, &key, &next);
		if (lru_lookup(fd, &key, &old)) {
			kept = (struct addr_domains){ .carried = 1 };
			for (i = 0; i < ATOM_MAX; i++)
				if (old.bits & 1ull << i && to[i] < ATOM_MAX)
					kept.bits |= 1ull << to[i];
			if (lru_update(bpf_map__fd(map), &key, &kept, BPF_ANY))
				die("map %s: %s", name, strerror(errno));
		}
		key = next;
	}
	close(fd);
}

static void carry_domains(void)
{
	int was_marks = bpf_obj_get(CONFIG_DIR "/domain_marks");
	__u64 was[ATOM_MAX] = {}, marks[ATOM_MAX];
	__u8 to[ATOM_MAX];
	__u32 i, j;

	conf_domain_marks(&conf, marks);
	for (i = 0; i < ATOM_MAX; i++) {
		set(skel->maps.domain_marks, &i, &marks[i]);
		if (was_marks >= 0)
			bpf_map_lookup_elem(was_marks, &i, &was[i]);
	}
	for (i = 0; i < ATOM_MAX; i++) {
		for (j = 0; j < ATOM_MAX && (!was[i] || was[i] != marks[j]);
		     j++)
			;
		to[i] = j;
	}
	carry_map("host_domains", skel->maps.host_domains, to);
	carry_map("lan_domains", skel->maps.lan_domains, to);
	if (was_marks >= 0)
		close(was_marks);
}

static void take_lru_key(void)
{
	int fd = bpf_map__fd(skel->maps.nh_key);
	static const struct nh_key none;

	if (bpf_map_lookup_elem(fd, &(__u32){ 0 }, &lru_key))
		die("map nh_key: %s", strerror(errno));
	if (!memcmp(&lru_key, &none, sizeof(none))) {
		if (getrandom(&lru_key, sizeof(lru_key), 0) != sizeof(lru_key))
			die("getrandom: %s", strerror(errno));
		set(skel->maps.nh_key, &(__u32){ 0 }, &lru_key);
	}
	skel->bss->lru_key = lru_key;
}

static __u32 times_forgotten(void)
{
	__u32 n = 0;

	bpf_map_lookup_elem(bpf_map__fd(skel->maps.forgets), &(__u32){ 0 }, &n);
	return n;
}

/* What belongs to this configuration alone takes the place of what belonged
 * to the one before in one step: whoever opens it finds all of the one or all
 * of the other. The programs that are still attached keep theirs.
 */
static void exchange_maps(void)
{
	struct bpf_map *const maps[] = { skel->maps.names, skel->maps.outbounds,
					 skel->maps.host_domains,
					 skel->maps.lan_domains,
					 skel->maps.domain_marks };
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
	if (bpf_program__pin(skel->progs.route, NEXT_DIR "/route"))
		die(NEXT_DIR "/route: %s", strerror(errno));
	if (renameat2(AT_FDCWD, NEXT_DIR, AT_FDCWD, CONFIG_DIR,
		      RENAME_EXCHANGE) &&
	    (errno != ENOENT || rename(NEXT_DIR, CONFIG_DIR)))
		die(CONFIG_DIR ": %s", strerror(errno));
	drop_config(NEXT_DIR);
}

static bool same_routing(const struct about *a, const struct about *b)
{
	return a->mark_tproxy == b->mark_tproxy &&
	       a->rule_priority == b->rule_priority &&
	       a->rule_table == b->rule_table;
}

/* The rule that the attached programs need goes when they are gone. If the
 * run before got no further than this, they are of the run before that.
 */
static void note_routing(const struct about *was)
{
	struct about before = about(ABOUT_BEFORE);

	if (!before.rule_table)
		before = *was;
	else if (!same_routing(was, &before) && !same_routing(was, &routing))
		remove_routing(was);
	if (same_routing(&before, &routing))
		before.rule_table = 0;
	set(skel->maps.about, &(__u32){ ABOUT_BEFORE }, &before);
	set(skel->maps.about, &(__u32){ ABOUT_NOW }, &routing);
}

static void drop_routing_before(void)
{
	struct about before = about(ABOUT_BEFORE);

	remove_routing(&before);
	set(skel->maps.about, &(__u32){ ABOUT_BEFORE }, &(struct about){});
}

static void write_accept_local(char value)
{
	int fd = open(ACCEPT_LOCAL, O_WRONLY | O_CLOEXEC);

	if (fd < 0 || write(fd, &value, 1) != 1)
		pr_warn(ACCEPT_LOCAL ": %s", strerror(errno));
	else
		pr_info(ACCEPT_LOCAL ": set to %c", value);
	if (fd >= 0)
		close(fd);
}

/* 1 on lo lets the proxies' answers in: they come from lo with the addresses
 * of this host's own interfaces as their source.
 */
static __u8 accept_local(const struct about *was)
{
	int fd = open(ACCEPT_LOCAL, O_RDONLY | O_CLOEXEC);
	char value = '0';

	if (fd < 0 || read(fd, &value, 1) != 1)
		die(ACCEPT_LOCAL ": %s", strerror(errno));
	close(fd);
	if (value != '1')
		write_accept_local('1');
	if (was->accept_local != LOCAL_UNTOUCHED)
		return was->accept_local;
	return value == '1' ? LOCAL_WAS_ON : LOCAL_WAS_OFF;
}

/* Nothing is attached yet: until everything is, or for as long as that fails,
 * one small program keeps this host from starting connections.
 */
static void shut_host(void)
{
	int cgroup = open(CGROUP, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	struct shut_bpf *shut = shut_bpf__open_and_load();
	struct bpf_link *link;

	if (cgroup < 0 || !shut)
		die("shut: %s", strerror(errno));
	link = bpf_program__attach_cgroup(shut->progs.shut, cgroup);
	if (!link || bpf_link__pin(link, LINK_DIR "/shut"))
		die(LINK_DIR "/shut: %s", strerror(errno));
	bpf_link__destroy(link);
	close(cgroup);
	shut_bpf__destroy(shut);
}

void keep_host(const char *config)
{
	if (!access(LINK_DIR "/shut", F_OK)) {
		pr_info("this host cannot start connections yet, as before");
	} else if (!access(LINK_DIR "/host_egress", F_OK) &&
		   about(ABOUT_NOW).abi == ABI) {
		pr_info("the programs of the run before go on routing until they are exchanged");
	} else if (conf_not_ready_reject(config)) {
		shut_host();
		pr_info("this host cannot start connections until everything is attached");
	} else {
		pr_info("nothing is routed until everything is attached: not-ready is not set");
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
	__u32 i, p, nports = 0;
	int nprogs = 0;
	struct lpm4 k4;
	struct lpm6 k6;
	__u16 port;
	__u8 one = 1;

	if (!t || !ports)
		die("out of memory");
	table_build(conf.nets, conf.nnets, t);
	for (i = 0; i < conf.nports; i++)
		for (p = conf.ports[i].lo; p <= conf.ports[i].hi; p++)
			ports[p] |= conf.ports[i].bits;
	for (p = 0; p < 1 << 16; p++)
		nports += ports[p] != 0;

	bpf_map__set_max_entries(skel->maps.seen,
				 conf.monitor.port ? SEEN_RING : getpagesize());
	bpf_program__set_autoload(skel->progs.sock_release, conf.monitor.port);
	bpf_program__set_autoload(skel->progs.unix_connect, conf.nunixes);
	if (conf.nunixes)
		check_connect_hook();
	if (conf.nunits)
		check_cgroup_hook();
	bpf_map__set_max_entries(skel->maps.by_unix,
				 at_least_one(conf.nunixes));
	bpf_map__set_max_entries(skel->maps.by_uid, at_least_one(conf.nuids));
	bpf_map__set_max_entries(skel->maps.by_gid, at_least_one(conf.ngids));
	bpf_map__set_max_entries(skel->maps.by_proc, at_least_one(conf.nprocs));
	bpf_program__set_autoload(skel->progs.cgroup_made, conf.nunits);
	bpf_program__set_autoload(skel->progs.cgroup_gone, conf.nunits);
	bpf_map__set_max_entries(skel->maps.by_unit, at_least_one(conf.nunits));
	bpf_map__set_max_entries(skel->maps.by_cgroup,
				 conf.nunits ? CGROUPS_MAX : 1);
	bpf_map__set_max_entries(skel->maps.by_mac, at_least_one(conf.nmacs));
	bpf_map__set_max_entries(skel->maps.by_port, at_least_one(nports));
	bpf_map__set_max_entries(skel->maps.pages, t->npages);
	bpf_map__set_max_entries(skel->maps.nets4, at_least_one(t->nnets4));
	bpf_map__set_max_entries(skel->maps.nets6, at_least_one(t->nnets6));
	if (bpfroute_bpf__load(skel))
		die("the kernel does not take the programs: %s",
		    strerror(errno));
	bpf_object__for_each_program(prog, skel->obj)
		nprogs += bpf_program__autoload(prog);
	pr_info("%d programs are in the kernel", nprogs);

	for (i = 0; i < conf.nuids; i++)
		set(skel->maps.by_uid, &conf.uids[i].id, &conf.uids[i].bits);
	for (i = 0; i < conf.ngids; i++)
		set(skel->maps.by_gid, &conf.gids[i].id, &conf.gids[i].bits);
	for (i = 0; i < conf.nprocs; i++)
		set(skel->maps.by_proc, &conf.procs[i].name,
		    &conf.procs[i].bits);
	for (i = 0; i < conf.nunits; i++)
		set(skel->maps.by_unit, &conf.units[i].name,
		    &conf.units[i].bits);
	for (i = 0; i < conf.nmacs; i++)
		set(skel->maps.by_mac, &conf.macs[i].mac, &conf.macs[i].bits);
	for (i = 0; i < conf.nunixes; i++)
		set(skel->maps.by_unix, &conf.unixes[i].path,
		    &conf.unixes[i].bits);
	for (p = 0; p < 1 << 16; p++) {
		port = p;
		if (ports[p])
			set(skel->maps.by_port, &port, &ports[p]);
	}
	for (i = 0; i < t->npages; i++)
		set(skel->maps.pages, &i, &t->pages[i]);
	for (i = 0; i < t->nnets4; i++) {
		k4 = (struct lpm4){ t->nets4[i].net.len,
				    t->nets4[i].net.ip.a[3] };
		set(skel->maps.nets4, &k4, &t->nets4[i].bits);
	}
	for (i = 0; i < t->nnets6; i++) {
		k6.len = t->nets6[i].net.len;
		memcpy(k6.addr, &t->nets6[i].net.ip, sizeof(k6.addr));
		set(skel->maps.nets6, &k6, &t->nets6[i].bits);
	}
	for (i = 0; i < (__u32)conf.nouts; i++)
		if (conf.outs[i].owned)
			set(skel->maps.proxy_uids, &conf.outs[i].owner, &one);
	memcpy(skel->bss->tops, t->tops, sizeof(t->tops));
	memcpy(skel->bss->class_bits, t->class_bits, sizeof(t->class_bits));
	memcpy(skel->bss->routes, conf.routes, sizeof(conf.routes));
	memcpy(skel->bss->dns_rules, conf.dns, sizeof(conf.dns));
	free(t->pages);
	free(t->nets4);
	free(t->nets6);
	free(t);
	free(ports);
}

void release(void)
{
	ring_buffer__free(binds);
	bpf_link__destroy(udp_iter);
	bpfroute_bpf__destroy(skel);
}

void load(void)
{
	LIBBPF_OPTS(bpf_object_open_opts, opts, .pin_root_path = PIN_DIR);
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct about was = about(ABOUT_NOW);
	char name[OUT_NAME + 1] = {};
	__u64 netns;
	socklen_t len = sizeof(netns);
	struct config *cfg;
	__u32 forgotten;
	__u16 port;
	__u8 out;
	__u32 i;

	if (fd < 0 || getsockopt(fd, SOL_SOCKET, SO_NETNS_COOKIE, &netns, &len))
		die("netns cookie: %s", strerror(errno));
	close(fd);

	skel = bpfroute_bpf__open_opts(&opts);
	if (!skel)
		die("the programs in this file cannot be used: %s",
		    strerror(errno));
	drop_stale_pins(&was);
	place_outbounds();
	fill();
	take_lru_key();
	forgotten = times_forgotten();
	carry_domains();

	cfg = &skel->bss->cfg;
	cfg->netns = netns;
	cfg->tcp_bits = conf.tcp_bits;
	cfg->udp_bits = conf.udp_bits;
	cfg->saddr_mask = conf.saddr_mask;
	cfg->daddr_mask = conf.daddr_mask;
	cfg->mark_tproxy = conf.mark_tproxy;
	cfg->mark_direct = conf.mark_direct;
	cfg->mark_hijack = conf.mark_hijack;
	cfg->monitor = conf.monitor.port != 0;
	cfg->nroutes = conf.nroutes;
	cfg->ndns = conf.ndns;
	while (!cfg->id)
		if (getrandom(&cfg->id, sizeof(cfg->id), 0) < 0)
			die("getrandom: %s", strerror(errno));
	for (i = 0; i < OUT_MAX; i++) {
		memset(name, 0, sizeof(name));
		memcpy(name, conf.outs[i].name, OUT_NAME);
		set(skel->maps.names, &i, name);
		set(skel->maps.outbounds, &i, &outs[i]);
		port = outs[i].port;
		out = i;
		if (port)
			set(skel->maps.proxy_ports, &port, &out);
	}
	stats_map(bpf_map__fd(skel->maps.relay_stats));
	if (conf.hijacks) {
		dns_in_child(release);
		cfg->relay_port =
			dns_start(was.abi == ABI ? was.relay_port : 0,
				  bpf_map__fd(skel->maps.socks),
				  bpf_map__fd(skel->maps.asks),
				  bpf_map__fd(skel->maps.host_domains),
				  bpf_map__fd(skel->maps.lan_domains),
				  bpf_map__fd(skel->maps.forgets));
	}

	routing.abi = ABI;
	routing.relay_port = cfg->relay_port;
	routing.mark_tproxy = conf.mark_tproxy;
	routing.rule_priority = conf.rule_priority;
	routing.rule_table = conf.rule_table;
	routing.accept_local = conf.mark_tproxy ? accept_local(&was) :
						  was.accept_local;
	note_routing(&was);
	exchange_maps();
	if (times_forgotten() != forgotten)
		forget_domains(bpf_map__fd(skel->maps.host_domains),
			       bpf_map__fd(skel->maps.lan_domains));
}

static void run(struct bpf_link *iter)
{
	int fd = iter ? bpf_iter_create(bpf_link__fd(iter)) : -1;
	char buf[64];

	if (fd < 0) {
		pr_warn_ratelimited("socket iterator: %s", strerror(errno));
		return;
	}
	while (read(fd, buf, sizeof(buf)) > 0)
		;
	close(fd);
}

static int on_bind(void *ctx, void *data, size_t size)
{
	(void)ctx;
	(void)data;
	(void)size;
	bound = true;
	return 0;
}

static void on_binds_ready(struct source *src)
{
	(void)src;
	ring_buffer__consume(binds);
	if (bound)
		run(udp_iter);
	bound = false;
}

/* The listeners: a proxy's is registered, and the monitor hears of each. */
bool find_listeners(void)
{
	struct bpf_link *tcp =
		bpf_program__attach_iter(skel->progs.tcp_listeners, NULL);

	run(tcp);
	bpf_link__destroy(tcp);
	return tcp;
}

/* The sockets that were there before these programs: every UDP socket gets
 * its identity, the proxies' are registered.
 */
static void find_sockets(void)
{
	if (!udp_iter)
		udp_iter =
			bpf_program__attach_iter(skel->progs.udp_sockets, NULL);
	if (!udp_iter || !find_listeners())
		die("socket iterator: %s", strerror(errno));
	run(udp_iter);
}

void attach_all(void)
{
	int cgroup = open(CGROUP, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	int ns = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
	struct bpf_program *prog;

	if (cgroup < 0 || ns < 0)
		die(CGROUP ": %s", strerror(errno));
	net_addrs();
	/* before the first program needs a proxy's socket, and again for what
	 * was bound while they were being attached
	 */
	find_sockets();
	if (conf.nunits)
		find_units(cgroup);
	attach(skel->progs.sock_create, AT_CGROUP, cgroup, "sock_create");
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
			attach(prog, AT_NETNS, ns, "%s",
			       bpf_program__name(prog));
			break;
		case BPF_PROG_TYPE_LSM:
			attach(prog, AT_LSM, 0, "%s", bpf_program__name(prog));
			break;
		default:
			attach(prog, AT_CGROUP, cgroup, "%s",
			       bpf_program__name(prog));
		}
	}
	find_sockets();
	drop_unwanted_links();
	drop_routing_before();
	close(cgroup);
	close(ns);
}

void unload(void)
{
	static const char *const dirs[] = { LINK_DIR, CONFIG_DIR, NEXT_DIR,
					    PIN_DIR };
	int lock = open(PIN_DIR, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	struct about was = about(ABOUT_NOW), before = about(ABOUT_BEFORE);
	struct dirent *e;
	char path[300];
	unsigned int i;
	DIR *dir;

	if (lock >= 0 && flock(lock, LOCK_EX | LOCK_NB))
		die(PIN_DIR ": in use: stop bpfroute.service first");
	dir = opendir(LINK_DIR);
	while (dir && (e = readdir(dir))) {
		snprintf(path, sizeof(path), LINK_DIR "/%s", e->d_name);
		if (e->d_type == DT_REG)
			unpin_link(path);
	}
	if (dir)
		closedir(dir);
	for (i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
		unpin_all(dirs[i]);
		rmdir(dirs[i]);
	}
	remove_routing(&was);
	remove_routing(&before);
	if (was.accept_local == LOCAL_WAS_OFF)
		write_accept_local('0');
}

/* The sockets that proxies bind from now on. */
void watch_binds(void)
{
	static struct source rebound = { on_binds_ready, -1 };

	binds = ring_buffer__new(bpf_map__fd(skel->maps.events), on_bind, NULL,
				 NULL);
	if (!binds)
		die("ring buffer: %s", strerror(errno));
	rebound.fd = ring_buffer__epoll_fd(binds);
	watch(&rebound);
}
