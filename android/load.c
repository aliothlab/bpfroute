// SPDX-License-Identifier: GPL-2.0-or-later
/* Loading the programs, replacing them when the configuration changes, and
 * removing them. The pins and the state in the maps are lost on reboot.
 */
#define pr_fmt(...) "load: " __VA_ARGS__
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "conf.h"
#include "connections.h"
#include "dest.h"
#include "dns.h"
#include "endings.h"
#include "fault.h"
#include "link.h"
#include "load.h"
#include "map.h"
#include "net.h"
#include "pin.h"
#include "records.h"
#include "relay.h"
#include "routing.h"
#include "rules.h"
#include "stats.h"
#include "bpf/android.h"
#include "bpf/stats.h"
#include "lib/compiler.h"
#include "lib/log.h"

#define ACCEPT_LOCAL "/proc/sys/net/ipv4/conf/lo/accept_local"

/* required for tcx */
#define LINUX_MAJOR 6
#define LINUX_MINOR 6

void prog_check_kernel(void)
{
	unsigned int major, minor;
	struct utsname os;

	uname(&os);
	if (sscanf(os.release, "%u.%u", &major, &minor) != 2 ||
	    major < LINUX_MAJOR ||
	    (major == LINUX_MAJOR && minor < LINUX_MINOR))
		die("Linux %s: too old, %u.%u or later needed", os.release,
		    LINUX_MAJOR, LINUX_MINOR);
	if (access("/sys/kernel/btf/vmlinux", R_OK))
		die("/sys/kernel/btf/vmlinux: %s, kernel without CONFIG_DEBUG_INFO_BTF",
		    strerror(errno));
	if (access("/sys/fs/bpf", W_OK))
		die("/sys/fs/bpf: %s", strerror(errno));
}

static struct before before_read(void)
{
	int fd = bpf_obj_get(PIN_DIR "/before");
	struct before b = {};
	__u32 zero = 0;

	if (fd < 0)
		return b;
	bpf_map_lookup_elem(fd, &zero, &b);
	close(fd);
	return b;
}

bool prog_there(void)
{
	return before_read().abi && !access(LINK_DIR "/to_socket", F_OK);
}

bool prog_attached(void)
{
	return before_read().abi == ANDROID_ABI && prog_there();
}

__u32 since_start(void)
{
	struct timespec t;

	clock_gettime(CLOCK_BOOTTIME, &t);
	return t.tv_sec;
}

time_t prog_since(void)
{
	return before_read().since;
}

__u32 prog_cleared(void)
{
	return before_read().cleared;
}

void prog_clear(__u32 now)
{
	struct before b = before_read();
	int fd = bpf_obj_get(PIN_DIR "/before");
	__u32 zero = 0;

	b.cleared = now;
	if (fd < 0 || bpf_map_update_elem(fd, &zero, &b, BPF_ANY))
		die(PIN_DIR "/before: %s", strerror(errno));
	close(fd);
}

void prog_count_again(void)
{
	static const char *const names[STAT_MAX] = {
#define KERNEL_STAT(id, name, what) [STAT_##id] = name,
#define RELAY_STAT(id, name, what) [STAT_##id] = name,
#include "bpf/stats_list.h"
	};
	int fd = bpf_obj_get(PIN_DIR "/stats");
	int relay = bpf_obj_get(PIN_DIR "/relay_stats");
	__u64 *zeros = calloc(libbpf_num_possible_cpus(), sizeof(*zeros));
	char text[512] = "";
	size_t n = 0;
	__u64 count;
	__u32 i, at;

	/* if the previous version had different counters, its maps are
	 * discarded when the programs are loaded
	 */
	for (i = 0; zeros && fd >= 0 && relay >= 0 && i < STAT_MAX; i++) {
		count = stats_read(fd, relay, i);
		if (!count)
			continue;
		if (n < sizeof(text))
			n += snprintf(text + n, sizeof(text) - n, "%s%s %llu",
				      n ? ", " : "", names[i], count);
		at = i < STAT_RELAY ? i : i - STAT_RELAY;
		if (bpf_map_update_elem(i < STAT_RELAY ? fd : relay, &at, zeros,
					BPF_ANY))
			pr_warn("failed to reset %s: %s", names[i],
				strerror(errno));
	}
	if (n)
		pr_info("counters of the previous version: %s", text);
	free(zeros);
	if (fd >= 0)
		close(fd);
	if (relay >= 0)
		close(relay);
}

static char accept_local_read(void)
{
	int fd = open(ACCEPT_LOCAL, O_RDONLY | O_CLOEXEC);
	char value;

	if (fd < 0 || read(fd, &value, 1) != 1)
		die(ACCEPT_LOCAL ": %s", strerror(errno));
	close(fd);
	return value;
}

static void accept_local_write(char value)
{
	int fd = open(ACCEPT_LOCAL, O_WRONLY | O_CLOEXEC);

	if (fd < 0 || write(fd, &value, 1) != 1)
		pr_warn(ACCEPT_LOCAL ": failed to write %c: %s", value,
			strerror(errno));
	if (fd >= 0)
		close(fd);
}

/* Responses from the proxies to the apps arrive on lo with a local source
 * address, which the kernel only accepts with this setting.
 */
static void change_system(struct before b)
{
	__u32 zero = 0;

	b.abi = ANDROID_ABI;
	if (!b.accept_local)
		b.accept_local = accept_local_read();
	if (!b.since)
		b.since = time(NULL);
	map_set(skel->maps.before, &zero, &b);
	accept_local_write('1');
}

static void set_size(struct bpf_map *map, size_t n)
{
	bpf_map__set_max_entries(map, n ? n : 1);
}

/* maps.h also contains maps for other platforms */
static void leave_out(void)
{
	struct bpf_map *const maps[] = {
		skel->maps.sock_info,	  skel->maps.last_query,
		skel->maps.host_flows,	  skel->maps.lan_flows,
		skel->maps.dns_query_src, skel->maps.tcp_redirects,
		skel->maps.frag_verdicts, skel->maps.dns_nat,
		skel->maps.by_gid,	  skel->maps.by_proc,
		skel->maps.by_unit,	  skel->maps.by_cgroup,
		skel->maps.by_iif,	  skel->maps.by_mac,
		skel->maps.by_inbound,	  skel->maps.by_unix,
		skel->maps.proxy_uids,	  skel->maps.exits,
		skel->maps.exit_marks,	  skel->maps.exit_links,
		skel->maps.exit_addrs,	  skel->maps.server_ports,
		skel->maps.dev_addrs,	  skel->maps.udp_local_addrs,
		skel->maps.wakeups,	  skel->maps.flow_events,
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(maps); i++)
		bpf_map__set_autocreate(maps[i], false);
}

void prog_try(void)
{
	struct bpf_map *map;

	prog_check_kernel();
	skel = bpfroute_bpf__open();
	if (!skel)
		die("failed to load object: %s", strerror(errno));
	leave_out();
	bpf_object__for_each_map(map, skel->obj)
		bpf_map__set_pin_path(map, NULL);
	if (bpfroute_bpf__load(skel))
		die("BPF program load failed: %s", strerror(errno));
	bpfroute_bpf__destroy(skel);
}

/* Conditions that only depend on the sender. system(essential) also depends on
 * the destination.
 */
static __u64 who_bits(const struct conf *c)
{
	__u64 bits = 0;
	size_t i;

	for (i = 0; i < c->nuids; i++)
		bits |= c->uids[i].bits;
	for (i = 0; i < c->nranges; i++)
		bits |= c->ranges[i].bits;
	for (i = 0; i < c->napps; i++)
		bits |= c->apps[i].bits;
	for (i = 0; i < c->napp_sets; i++)
		bits |= c->app_sets[i].bits;
	return bits & ~c->essential;
}

/* Number of rules at the start of route that only depend on the sender.
 * closing: number up to the last one with reject or lan-only, or 0.
 */
static int first_rules(const struct conf *c, int *closing)
{
	__u64 who = who_bits(c);
	int i;

	*closing = 0;
	for (i = 0; i < c->nroutes; i++) {
		if (!c->routes[i].match || c->routes[i].match & ~who)
			break;
		if (c->routes[i].out == OUT_REJECT ||
		    c->routes[i].out == OUT_LAN_ONLY)
			*closing = i + 1;
	}
	return i;
}

void prog_check_rules(const struct conf *c)
{
	int closing, i = first_rules(c, &closing);

	for (; i < c->nroutes; i++)
		if (c->routes[i].out == OUT_LAN_ONLY)
			die("%s: a rule with lan-only can only use app() and uid(), and must precede all other rules",
			    c->route_text[i]);
}

static void fill_first(void)
{
	int closing, i;

	first_rules(conf, &closing);
	skel->bss->nfirst = closing;
	for (i = 0; i < conf->nouts && conf->outs[i].port; i++)
		;
	skel->bss->to_lan = i < conf->nouts ? i : OUT_LOCAL;
}

/* Reuse the map of Android. If it is not available, the map remains empty. */
static void open_tags(void)
{
	LIBBPF_OPTS(bpf_obj_get_opts, opts, .file_flags = BPF_F_RDONLY);
	int fd = bpf_obj_get_opts(TAGS, &opts);

	if (fd < 0 || bpf_map__reuse_fd(skel->maps.tags, fd))
		pr_warn(TAGS
			": %s, connections made by system apps on behalf of other apps are not recognized",
			strerror(errno));
	if (fd >= 0)
		close(fd);
}

static void fill_ranges(void)
{
	size_t i;

	if (conf->nranges > RANGES_MAX)
		die("more than %d ranges in uid()", RANGES_MAX);
	for (i = 0; i < conf->nranges; i++)
		skel->bss->ranges[i] = (struct uid_range){
			.from = conf->ranges[i].from,
			.to = conf->ranges[i].to,
			.bits = conf->ranges[i].bits,
		};
	skel->bss->nranges = conf->nranges;
}

static void fill_outbounds(void)
{
	char name[OUT_NAME + 1];
	struct outbound o;
	__u32 i;
	__u8 out;

	for (i = 0; i < (__u32)conf->nouts; i++) {
		o = (struct outbound){ .port = conf->outs[i].port };
		skel->bss->server_ports_of[i] = conf->outs[i].server.port;
		out = i;
		memset(name, 0, sizeof(name));
		memcpy(name, conf->outs[i].name, OUT_NAME);
		map_set(skel->maps.outbound_names, &i, name);
		map_set(skel->maps.outbounds, &i, &o);
		if (o.port)
			map_set(skel->maps.proxy_ports, &o.port, &out);
	}
}

/* Update the pins of maps that commands read. */
static void pin_again(struct bpf_map *map)
{
	char path[64];

	snprintf(path, sizeof(path), CONFIG_DIR "/%s", bpf_map__name(map));
	unlink(path);
	if (bpf_map__pin(map, path))
		die("%s: %s", path, strerror(errno));
}

static void pin_program(struct bpf_program *prog)
{
	char path[64];

	snprintf(path, sizeof(path), PIN_DIR "/%s", bpf_program__name(prog));
	unlink(path);
	if (bpf_program__pin(prog, path))
		die("%s: %s", path, strerror(errno));
}

static void make_dirs(void)
{
	if ((mkdir(PIN_DIR, 0700) && errno != EEXIST) ||
	    (mkdir(LINK_DIR, 0700) && errno != EEXIST) ||
	    (mkdir(CONFIG_DIR, 0700) && errno != EEXIST))
		die(PIN_DIR ": %s", strerror(errno));
}

/* Load the programs, after setting the size of the maps. */
static void load_skel(struct conf *c)
{
	LIBBPF_OPTS(bpf_object_open_opts, opts, .pin_root_path = PIN_DIR);
	struct bpf_program *prog;
	struct dest_maps dest;

	skel = bpfroute_bpf__open_opts(&opts);
	if (!skel)
		die("failed to load object: %s", strerror(errno));
	dest = (struct dest_maps){
		.by_port = skel->maps.by_port,
		.lpm4_pages = skel->maps.lpm4_pages,
		.lpm4 = skel->maps.lpm4,
		.lpm6 = skel->maps.lpm6,
	};
	dest_size(c, &dest);
	set_size(skel->maps.by_uid, APPS_MAX);
	set_size(skel->maps.proxy_socks, SOCKETS);
	leave_out();
	open_tags();
	if (bpfroute_bpf__load(skel))
		die("BPF program load failed: %s", strerror(errno));
	bpf_object__for_each_program(prog, skel->obj)
		pr_debug("loaded %s", bpf_program__name(prog));
	dest.lpm4_top = skel->bss->lpm4_top;
	dest.class_bits = skel->bss->class_bits;
	dest_fill(&dest);
}

static void fill_config(void)
{
	struct config *cfg = &skel->bss->cfg;

	cfg->tcp_bits = conf->tcp_bits;
	cfg->udp_bits = conf->udp_bits;
	cfg->stun_bits = conf->stun_bits & ~conf->udp_bits;
	cfg->daddr_mask = conf->daddr_mask;
	cfg->client_uid = conf->client_uid;
	cfg->nroutes = conf->nroutes;
	cfg->ndns = conf->ndns;
	while (!cfg->id)
		if (getrandom(&cfg->id, sizeof(cfg->id), 0) < 0)
			die("getrandom: %s", strerror(errno));
}

void prog_load(struct conf *c, bool held)
{
	struct before before = before_read();

	if (before.abi && before.abi != ANDROID_ABI) {
		pr_notice(
			"failed to reuse pinned maps: layout changed, flushing flows and addresses");
		pin_clear(PIN_DIR);
	}
	make_dirs();
	load_skel(c);
	memcpy(skel->bss->routes, conf->routes, sizeof(conf->routes));
	memcpy(skel->bss->dns_rules, conf->dns, sizeof(conf->dns));
	fill_ranges();
	fill_first();
	skel->bss->held = held;
	skel->bss->essential = conf->essential;
	fill_outbounds();
	records_init(&(struct record_maps){
		.domains = bpf_map__fd(skel->maps.domains),
		.records = bpf_map__fd(skel->maps.records),
		.strings = bpf_map__fd(skel->maps.strings),
		.programs = bpf_map__fd(skel->maps.programs),
		.numbered = bpf_map__fd(skel->maps.numbered),
		.flushes = bpf_map__fd(skel->maps.flushes) });
	fill_config();
	rules_put(held);
	stats_map(bpf_map__fd(skel->maps.relay_stats));
	fault_maps(bpf_map__fd(skel->maps.outbounds),
		   bpf_map__fd(skel->maps.proxy_socks),
		   bpf_map__fd(skel->maps.exits));
	if (conf->hijacks) {
		relay_init(bpf_map__fd(skel->maps.choices),
			   bpf_map__fd(skel->maps.queries));
		dns_start(0, bpf_map__fd(skel->maps.flushes), prog_release);
	}
	change_system(before);
}

void prog_attach(void (*changed)(void))
{
	const struct routing routing = { .mark = conf->mark_tproxy,
					 .priority = conf->rule_priority,
					 .table = conf->rule_table };
	int cgroup = open(CGROUP, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	int ns = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);

	if (cgroup < 0 || ns < 0)
		die("%s: %s", cgroup < 0 ? CGROUP : "/proc/self/ns/net",
		    strerror(errno));
	routing_set(&routing, MARK);
	/* responses need the policy routing rule and the sockets */
	net_watch(changed);
	link_attach(skel->progs.to_socket, AT_NETNS, ns, "to_socket");
	link_attach(skel->progs.own_address4, AT_CGROUP, cgroup,
		    "own_address4");
	link_attach(skel->progs.own_address6, AT_CGROUP, cgroup,
		    "own_address6");
	net_read();
	if (changed) {
		endings_start();
		link_attach(skel->progs.server_answers, AT_TRACE, 0,
			    "server_answers");
		if (!link_attach(skel->progs.proxy_answers, AT_TCX,
				 LOOPBACK_IFINDEX, "proxy_answers"))
			die("lo: %s", strerror(errno));
	}
	link_finish();
	pin_program(skel->progs.end_proxied);
	pin_program(skel->progs.servers_now);
	pin_program(skel->progs.open_now);
	pin_again(skel->maps.outbound_names);
	pin_again(skel->maps.outbounds);
	pin_again(skel->maps.domains);
	pin_again(skel->maps.flows);
	pin_again(skel->maps.refusals);
	pin_again(skel->maps.lookups);
	pin_again(skel->maps.health);
	pin_again(skel->maps.troubles);
	pin_again(skel->maps.heard);
	pin_again(skel->maps.route_texts);
	pin_again(skel->maps.uplinks);
	pin_again(skel->maps.in_use);
	close(cgroup);
	close(ns);
}

void prog_release(void)
{
	bpfroute_bpf__destroy(skel);
}

void prog_unload(void)
{
	static const char *const dirs[] = { LINK_DIR, CONFIG_DIR, PIN_DIR };
	const struct routing was = { .mark = MARK,
				     .priority = PRIORITY,
				     .table = TABLE };
	struct before before = before_read();
	DIR *dir = opendir(LINK_DIR);
	struct dirent *e;
	char path[300];
	unsigned int i, uplink;
	int n = 0;

	routing_set(&(struct routing){}, MARK);
	connections_end_proxied();
	while (dir && (e = readdir(dir))) {
		if (e->d_type != DT_REG)
			continue;
		snprintf(path, sizeof(path), LINK_DIR "/%s", e->d_name);
		link_unpin(path);
		if (sscanf(e->d_name, "uplink_%u", &uplink) == 1)
			net_take_link_local(uplink, false);
		n++;
	}
	if (dir)
		closedir(dir);
	routing_remove(&was);
	if (before.accept_local)
		accept_local_write(before.accept_local);
	for (i = 0; i < ARRAY_SIZE(dirs); i++) {
		pin_clear(dirs[i]);
		rmdir(dirs[i]);
	}
	pr_info("detached %d links", n);
}
