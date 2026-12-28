// SPDX-License-Identifier: GPL-2.0-or-later
/* What the configuration is in the tables of the programs. */
#define pr_fmt(...) "load: " __VA_ARGS__
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include "conf.h"
#include "dest.h"
#include "fill.h"
#include "hooks.h"
#include "map.h"
#include "bpf/event.h"
#include "lib/log.h"

static void set_size(struct bpf_map *map, size_t n)
{
	bpf_map__set_max_entries(map, n ? n : 1);
}

/* A table without an entry is not possible, one with a single place costs next
 * to nothing.
 */
static void size_tables(void)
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
}

/* What this configuration does not use is not loaded, and costs no packet
 * anything.
 */
static void choose_programs(void)
{
	bpf_program__set_autoload(skel->progs.sock_release, conf->monitor.port);
	bpf_program__set_autoload(skel->progs.unix_connect, conf->nunixes);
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

static void fill_conditions(void)
{
	const __u8 one = 1;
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
	for (i = 0; i < (size_t)conf->nouts; i++)
		if (conf->outs[i].owned)
			map_set(skel->maps.proxy_uids, &conf->outs[i].owner,
				&one);
}

void fill_load(struct conf *c)
{
	struct dest_maps dest = {
		.by_port = skel->maps.by_port,
		.lpm4_pages = skel->maps.lpm4_pages,
		.lpm4 = skel->maps.lpm4,
		.lpm6 = skel->maps.lpm6,
	};

	dest_size(c, &dest);
	size_tables();
	choose_programs();
	load_programs();
	fill_conditions();
	dest.lpm4_top = skel->bss->lpm4_top;
	dest.class_bits = skel->bss->class_bits;
	dest_fill(&dest);
	memcpy(skel->bss->routes, conf->routes, sizeof(conf->routes));
	memcpy(skel->bss->dns_rules, conf->dns, sizeof(conf->dns));
}
