/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef STATS_H
#define STATS_H

#include <linux/types.h>
#include "bpf/stats.h"

/* where stats_count() counts, in this process and the ones it forks */
void stats_map(int fd);
void stats_count(__u32 which);
__u64 stats_read(int fd, int relay_fd, __u32 which);

#endif
