/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The programs in the kernel, for the files that fill their tables. */
#ifndef LOAD_H
#define LOAD_H

#include "daemon.h"
#include "publish.h"
#include "bpfroute.skel.h"

#define LINK_DIR PIN_DIR "/links"

enum { AT_CGROUP, AT_NETNS, AT_TCX, AT_LSM, AT_TRACE };

extern struct bpfroute_bpf *skel;
/* until everything is attached, whatever fails ends the program */
extern bool starting;

bool map_set(struct bpf_map *map, const void *key, const void *value);
bool map_publish_data(struct bpf_map *map, const void *key, const void *data,
		      size_t size);
#define map_publish(map, key, data) \
	map_publish_data(map, key, data, sizeof(*(data)))
bool prog_attach(struct bpf_program *prog, int how, int target, const char *fmt,
		 ...) __attribute__((format(printf, 4, 5)));
void prog_detach(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

void hooks_check_connect(void);
void hooks_check_cgroup(void);
void units_find(int cgroup);

void prog_recover(void);
void prog_block_until_ready(const char *config);
void prog_load(const char *config);
void prog_watch_wakeups(void);
void prog_attach_all(void);
bool prog_find_listeners(void);
void prog_release(void);
void prog_unload(void);

#endif
