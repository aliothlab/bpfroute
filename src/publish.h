/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The tables that the daemon alone writes. */
#ifndef PUBLISH_H
#define PUBLISH_H

#include <stdbool.h>
#include <stddef.h>
#include <linux/types.h>

/* bpf_map_update_elem(), again when the kernel could not just now */
bool publish_update(int fd, const void *key, const void *value, __u64 flags);

/* PUBLISHED() values, which may be changed in place */
bool publish_data(int fd, const void *key, const void *data, size_t size);
bool published_data(int fd, const void *key, void *data, size_t size);

/* any other value, which stays as it is until its key is deleted */
bool publish_once(int fd, const void *key, const void *value);

void unpublish(int fd, const void *key);

#define publish(fd, key, ...) \
	publish_data(fd, key, __VA_ARGS__, sizeof(*(__VA_ARGS__)))
#define published(fd, key, data) published_data(fd, key, data, sizeof(*(data)))

#endif
