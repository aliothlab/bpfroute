/* SPDX-License-Identifier: GPL-2.0-only */
/* The tables that the daemon alone writes. */
#ifndef PUBLISH_H
#define PUBLISH_H

#include <stdbool.h>
#include <stddef.h>
#include "bpf/abi.h"

bool publish_data(int fd, const void *key, const void *data, size_t size);
bool published_data(int fd, const void *key, void *data, size_t size);
void unpublish(int fd, const void *key);

#define publish(fd, key, ...) \
	publish_data(fd, key, __VA_ARGS__, sizeof(*(__VA_ARGS__)))
#define published(fd, key, data) published_data(fd, key, data, sizeof(*(data)))

#endif
