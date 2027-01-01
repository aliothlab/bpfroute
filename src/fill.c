// SPDX-License-Identifier: GPL-2.0-or-later
/* Conversion of the configuration into the maps of the programs. */
#define pr_fmt(...) "load: " __VA_ARGS__
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "conf.h"
#include "fill.h"
#include "hooks.h"
#include "map.h"
#include "table.h"
#include "bpf/event.h"
#include "lib/log.h"

#define PORTS 65536

static struct table *build_prefixes(struct conf *c)
{
	struct table *t = calloc(1, sizeof(*t));

	if (!t)
		die("out of memory");
	table_build(c->nets, c->nnets, t);
	free(c->nets);
	c->nets = NULL;
	c->nnets = 0;
	return t;
}

/* conditions for each port; returns the number of ports with any */
static __u32 build_ports(__u64 *ports)
{
	__u32 p, n = 0;
	size_t i;

	for (i = 0; i < conf->nports; i++)
		for (p = conf->ports[i].lo; p <= conf->ports[i].hi; p++)
			ports[p] |= conf->ports[i].bits;
	for (p = 0; p < PORTS; p++)
		n += ports[p] != 0;
	return n;
}

static void set_size(struct bpf_map *map, size_t n)
{
	bpf_map__set_max_entries(map, n ? n : 1);
}

/* Maps cannot have zero entries, so unused ones get a size of one. */
static void size_tables(const struct table *t, __u32 nports)
{
	__u32 i, nexits = 0;

	for (i = 0; i < (__u32)conf->nouts; i++)
		nexits += conf->outs[i].mark != 0;

	set_size(skel->maps.flow_events,
		 conf->monitor.port ? EVENT_RING : getpagesize());
	set_size(skel->maps.by_uid, conf->nuids);
	set_size(skel->maps.by_gid, conf->ngids);
	set_size(skel->maps.by_proc, conf->nprocs);
	set_size(skel->maps.by_unix, conf->nunixes);
	set_size(skel->maps.by_unit, conf->nunits);
	set_size(skel->maps.by_cgroup, conf->nunits ? CGROUPS_MAX : 0);
	set_size(skel->maps.by_mac, conf->nmacs);
	set_size(skel->maps.by_inbound, conf->nins);
	set_size(skel->maps.server_ports, conf->nins);
	set_size(skel->maps.exits, nexits ? OUT_MAX : 0);
	set_size(skel->maps.exit_marks, nexits);
	set_size(skel->maps.exit_links, nexits);
	set_size(skel->maps.exit_addrs, nexits * ADDRS_OF_EXIT);
	set_size(skel->maps.by_port, nports);
	set_size(skel->maps.lpm4_pages, t->nlpm4_pages);
	set_size(skel->maps.lpm4, t->nlpm4);
	set_size(skel->maps.lpm6, t->nlpm6);
}

/* Programs that the configuration does not need are not loaded, to avoid
 * overhead for each packet.
 */
static void choose_programs(void)
{
	bool exits = false;
	int i;

	for (i = 0; i < conf->nouts; i++)
		exits |= conf->outs[i].oifname[0];
	bpf_program__set_autoload(skel->progs.sock_release, conf->monitor.port);
	bpf_program__set_autoload(skel->progs.unix_connect, conf->nunixes);
	bpf_program__set_autoload(skel->progs.sendmsg4, exits);
	bpf_program__set_autoload(skel->progs.sendmsg6, exits);
	bpf_program__set_autoload(skel->progs.take_option,
				  conf->nins || conf->resolves);
	bpf_program__set_autoload(skel->progs.cgroup_mkdir, conf->nunits);
	bpf_program__set_autoload(skel->progs.cgroup_rmdir, conf->nunits);
	if (conf->nunixes)
		hooks_check_connect();
	if (conf->nunits)
		hooks_check_cgroup();
}

static void load_programs(void)
{
	struct bpf_program *prog;
	int n = 0;

	if (bpfroute_bpf__load(skel))
		die("BPF program load failed: %s", strerror(errno));
	bpf_object__for_each_program(prog, skel->obj)
		n += bpf_program__autoload(prog);
	pr_info("loaded %d programs", n);
}

static void fill_conditions(const __u64 *ports)
{
	const __u8 one = 1;
	__u32 p;
	__u16 port;
	size_t i;

	for (i = 0; i < conf->nuids; i++)
		map_set(skel->maps.by_uid, &conf->uids[i].id,
			&conf->uids[i].bits);
	for (i = 0; i < conf->ngids; i++)
		map_set(skel->maps.by_gid, &conf->gids[i].id,
			&conf->gids[i].bits);
	for (i = 0; i < conf->nprocs; i++)
		map_set(skel->maps.by_proc, &conf->procs[i].name,
			&conf->procs[i].bits);
	for (i = 0; i < conf->nunits; i++)
		map_set(skel->maps.by_unit, &conf->units[i].name,
			&conf->units[i].bits);
	for (i = 0; i < conf->nmacs; i++)
		map_set(skel->maps.by_mac, &conf->macs[i].mac,
			&conf->macs[i].bits);
	for (i = 0; i < (size_t)conf->nins; i++) {
		map_set(skel->maps.by_inbound, &conf->ins[i].name,
			&conf->ins[i].bits);
		map_set(skel->maps.server_ports, &conf->ins[i].port, &one);
	}
	for (i = 0; i < conf->nunixes; i++)
		map_set(skel->maps.by_unix, &conf->unixes[i].path,
			&conf->unixes[i].bits);
	for (p = 0; p < PORTS; p++) {
		port = p;
		if (ports[p])
			map_set(skel->maps.by_port, &port, &ports[p]);
	}
	for (i = 0; i < (size_t)conf->nouts; i++)
		if (conf->outs[i].owned)
			map_set(skel->maps.proxy_uids, &conf->outs[i].owner,
				&one);
}

static void fill_prefixes(const struct table *t)
{
	struct lpm4 k4;
	struct lpm6 k6;
	__u32 i;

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
	memcpy(skel->bss->lpm4_top, t->lpm4_top, sizeof(t->lpm4_top));
	memcpy(skel->bss->class_bits, t->class_bits, sizeof(t->class_bits));
}

void fill_load(struct conf *c)
{
	__u64 *ports = calloc(PORTS, sizeof(*ports));
	struct table *t = build_prefixes(c);

	if (!ports)
		die("out of memory");
	size_tables(t, build_ports(ports));
	choose_programs();
	load_programs();
	fill_conditions(ports);
	fill_prefixes(t);
	memcpy(skel->bss->routes, conf->routes, sizeof(conf->routes));
	memcpy(skel->bss->dns_rules, conf->dns, sizeof(conf->dns));
	free(t->lpm4_pages);
	free(t->lpm4);
	free(t->lpm6);
	free(t);
	free(ports);
}
