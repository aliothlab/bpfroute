/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Maps written only by the daemon. */
#ifndef PUBLISH_H
#define PUBLISH_H

#include <stdbool.h>
#include <stddef.h>
#include <linux/types.h>

/* bpf_map_update_elem() with retries for temporary failures */
bool publish_update(int fd, const void *key, const void *value, __u64 flags);

/* for PUBLISHED() values, which can be updated in place */
bool publish_data(int fd, const void *key, const void *data, size_t size);
bool published_data(int fd, const void *key, void *data, size_t size);

/* for all other values, which are not modified until the key is deleted */
bool publish_once(int fd, const void *key, const void *value);

void unpublish(int fd, const void *key);

#define publish(fd, key, ...) \
	publish_data(fd, key, __VA_ARGS__, sizeof(*(__VA_ARGS__)))
#define published(fd, key, data) published_data(fd, key, data, sizeof(*(data)))

#endif
