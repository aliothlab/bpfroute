// SPDX-License-Identifier: GPL-2.0-or-later
/* Destination conditions in the maps of the programs, see dest.h. */
#define pr_fmt(...) "load: " __VA_ARGS__
#include <stdlib.h>
#include <string.h>
#include "dest.h"
#include "map.h"
#include "table.h"
#include "lib/log.h"

#define PORTS 65536

/* set by dest_size(), released by dest_fill() */
static struct table *table;
static __u64 *ports;

/* conditions for each port; returns the number of ports with any */
static __u32 build_ports(void)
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

void dest_size(struct conf *c, const struct dest_maps *maps)
{
	table = calloc(1, sizeof(*table));
	ports = calloc(PORTS, sizeof(*ports));
	if (!table || !ports)
		die("out of memory");
	table_build(c->nets, c->nnets, table);
	free(c->nets);
	c->nets = NULL;
	c->nnets = 0;
	set_size(maps->by_port, build_ports());
	set_size(maps->lpm4_pages, table->nlpm4_pages);
	set_size(maps->lpm4, table->nlpm4);
	set_size(maps->lpm6, table->nlpm6);
}

static void fill_prefixes(const struct dest_maps *maps)
{
	struct lpm4 k4;
	struct lpm6 k6;
	__u32 i;

	for (i = 0; i < table->nlpm4_pages; i++)
		map_set(maps->lpm4_pages, &i, &table->lpm4_pages[i]);
	for (i = 0; i < table->nlpm4; i++) {
		k4 = (struct lpm4){ table->lpm4[i].net.len,
				    table->lpm4[i].net.ip.a[3] };
		map_set(maps->lpm4, &k4, &table->lpm4[i].bits);
	}
	for (i = 0; i < table->nlpm6; i++) {
		k6.len = table->lpm6[i].net.len;
		memcpy(k6.addr, &table->lpm6[i].net.ip, sizeof(k6.addr));
		map_set(maps->lpm6, &k6, &table->lpm6[i].bits);
	}
	memcpy(maps->lpm4_top, table->lpm4_top, sizeof(table->lpm4_top));
	memcpy(maps->class_bits, table->class_bits, sizeof(table->class_bits));
}

void dest_fill(const struct dest_maps *maps)
{
	__u16 port;
	__u32 p;

	for (p = 0; p < PORTS; p++) {
		port = p;
		if (ports[p])
			map_set(maps->by_port, &port, &ports[p]);
	}
	fill_prefixes(maps);
	free(table->lpm4_pages);
	free(table->lpm4);
	free(table->lpm6);
	free(table);
	free(ports);
	table = NULL;
	ports = NULL;
}
