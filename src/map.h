/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Access to the programs and their maps. */
#ifndef MAP_H
#define MAP_H

#include <stdbool.h>
#include <stddef.h>
#include <bpf/libbpf.h>
#include "bpf/config.h" /* IWYU pragma: keep: for the skeleton */
#include "bpfroute.skel.h"

/* programs of the current configuration */
extern struct bpfroute_bpf *skel;
/* until all programs are attached, errors are fatal */
extern bool starting;

/* returns false and logs an error on failure */
bool map_set(struct bpf_map *map, const void *key, const void *value);
bool map_publish_data(struct bpf_map *map, const void *key, const void *data,
		      size_t size);
#define map_publish(map, key, data) \
	map_publish_data(map, key, data, sizeof(*(data)))

#endif
