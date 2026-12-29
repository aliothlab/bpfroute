/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The programs in the kernel and their tables, for the files that fill them. */
#ifndef MAP_H
#define MAP_H

#include <stdbool.h>
#include <stddef.h>
#include <bpf/libbpf.h>
#include "bpf/config.h" /* IWYU pragma: keep: for the skeleton */
#include "bpfroute.skel.h"

/* those of the configuration in use */
extern struct bpfroute_bpf *skel;
/* until everything is attached, whatever fails ends the program */
extern bool starting;

/* false, and it is logged, if the table did not take it */
bool map_set(struct bpf_map *map, const void *key, const void *value);
bool map_publish_data(struct bpf_map *map, const void *key, const void *data,
		      size_t size);
#define map_publish(map, key, data) \
	map_publish_data(map, key, data, sizeof(*(data)))

#endif
