/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Where something goes, in the tables of the programs: its port, and its address
 * as table.h has it.
 */
#ifndef DEST_H
#define DEST_H

#include <bpf/libbpf.h>
#include "conf.h"

/* The maps that maps.h has under these names; the arrays are there once the
 * programs are loaded.
 */
struct dest_maps {
	struct bpf_map *by_port;
	struct bpf_map *lpm4_pages;
	struct bpf_map *lpm4;
	struct bpf_map *lpm6;
	__u16 *lpm4_top;
	__u64 *class_bits;
};

/* Before the programs are loaded: the tables are as large as this configuration
 * needs. The prefixes of the configuration are gone afterwards.
 */
void dest_size(struct conf *c, const struct dest_maps *maps);
/* and when they are */
void dest_fill(const struct dest_maps *maps);

#endif
