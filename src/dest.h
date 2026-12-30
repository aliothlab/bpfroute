/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Destination conditions in the maps of the programs: ports, and addresses as
 * built by table.h.
 */
#ifndef DEST_H
#define DEST_H

#include <bpf/libbpf.h>
#include "conf.h"

/* Maps with these names in maps.h. The arrays are only available after loading.
 */
struct dest_maps {
	struct bpf_map *by_port;
	struct bpf_map *lpm4_pages;
	struct bpf_map *lpm4;
	struct bpf_map *lpm6;
	__u16 *lpm4_top;
	__u64 *class_bits;
};

/* Set the size of the maps before the programs are loaded. This releases the
 * prefixes of the configuration.
 */
void dest_size(struct conf *c, const struct dest_maps *maps);
/* fill the maps after loading */
void dest_fill(const struct dest_maps *maps);

#endif
