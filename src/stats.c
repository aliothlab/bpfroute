// SPDX-License-Identifier: GPL-2.0-or-later
/* The counters of what went wrong. The programs keep theirs per CPU; the
 * daemon and the children it forks for the relay share a page of memory that
 * is a table in the kernel, so that both outlive a restart.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "daemon.h"
#include "stats.h"

#define RELAY_STATS (STAT_MAX - STAT_RELAY)

static __u64 *relay;

void stats_map(int fd)
{
	size_t size = RELAY_STATS * sizeof(*relay);

	relay = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (relay == MAP_FAILED)
		die("map relay_stats: %s", strerror(errno));
}

void stats_count(__u32 which)
{
	if (relay)
		__atomic_fetch_add(&relay[which - STAT_RELAY], 1,
				   __ATOMIC_RELAXED);
}

__u64 stats_read(int fd, int relay_fd, __u32 which)
{
	static __u64 *values;
	static int ncpus;
	__u32 i = which;
	__u64 sum = 0;

	if (!values) {
		ncpus = libbpf_num_possible_cpus();
		values = ncpus > 0 ? calloc(ncpus, sizeof(*values)) : NULL;
		if (!values)
			die("map stats: no memory for its values");
	}
	if (which >= STAT_RELAY) {
		i -= STAT_RELAY;
		if (bpf_map_lookup_elem(relay_fd, &i, &sum))
			die("map relay_stats: %s", strerror(errno));
		return sum;
	}
	if (bpf_map_lookup_elem(fd, &i, values))
		die("map stats: %s", strerror(errno));
	for (int cpu = 0; cpu < ncpus; cpu++)
		sum += values[cpu];
	return sum;
}
