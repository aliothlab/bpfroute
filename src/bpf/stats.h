/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The numbers of the counters in stats_list.h. */
#ifndef BPF_STATS_H
#define BPF_STATS_H

#define STAT_SLOTS 64

enum {
#define KERNEL_STAT(id, ...) STAT_##id,
#include "stats_list.h"
	STAT_RELAY,
	STAT_BEFORE_RELAY = STAT_RELAY - 1,
#define RELAY_STAT(id, ...) STAT_##id,
#include "stats_list.h"
	STAT_MAX
};

_Static_assert(STAT_RELAY <= STAT_SLOTS, "more counters than places");
_Static_assert(STAT_MAX - STAT_RELAY <= STAT_SLOTS,
	       "more counters than places");

#endif
