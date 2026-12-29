/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef STATS_H
#define STATS_H

#include <linux/types.h>

/* set the map used by stats_count() in this process and its children */
void stats_map(int fd);
void stats_count(__u32 which);
__u64 stats_read(int fd, int relay_fd, __u32 which);

#endif
