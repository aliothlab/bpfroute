// SPDX-License-Identifier: GPL-2.0-or-later
/* The programs in the kernel and their tables: see map.h. */
#define pr_fmt(...) "load: " __VA_ARGS__
#include <errno.h>
#include <string.h>
#include "map.h"
#include "publish.h"
#include "lib/log.h"

struct bpfroute_bpf *skel;
bool starting = true;

static bool map_written(const struct bpf_map *map, bool ok)
{
	if (ok)
		return true;
	if (starting)
		die("map %s: %s", bpf_map__name(map), strerror(errno));
	pr_ratelimited(LOG_WARNING, "map %s: failed to update: %s",
		       bpf_map__name(map), strerror(errno));
	return false;
}

bool map_set(struct bpf_map *map, const void *key, const void *value)
{
	return map_written(map, publish_update(bpf_map__fd(map), key, value,
					       BPF_ANY));
}

bool map_publish_data(struct bpf_map *map, const void *key, const void *data,
		      size_t size)
{
	return map_written(map,
			   publish_data(bpf_map__fd(map), key, data, size));
}
