/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef LOAD_H
#define LOAD_H

#include "daemon.h"
#include "publish.h"
#include "bpfroute.skel.h"

#define LINK_DIR PIN_DIR "/links"
#define CGROUP "/sys/fs/cgroup"

enum { AT_CGROUP, AT_NETNS, AT_TCX, AT_LSM, AT_TRACE };

extern struct bpfroute_bpf *skel;
/* until everything is attached, whatever fails ends the program */
extern bool starting;

bool set(struct bpf_map *map, const void *key, const void *value);
bool map_publish_data(struct bpf_map *map, const void *key, const void *data,
		      size_t size);
#define map_publish(map, key, data) \
	map_publish_data(map, key, data, sizeof(*(data)))
bool attach(struct bpf_program *prog, int how, int target, const char *fmt, ...)
	__attribute__((format(printf, 4, 5)));
void drop_link(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

void check_connect_hook(void);
void check_cgroup_hook(void);
void find_units(int cgroup);

void keep_host(const char *config);
void load(void);
void watch_binds(void);
void attach_all(void);
bool find_listeners(void);
void release(void);
void unload(void);

#endif
