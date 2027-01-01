/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Choosing what to remove from a full table that is shared by many sources. */
#ifndef EVICT_H
#define EVICT_H

#include <stddef.h>
#include <linux/types.h>

/* An entry of the table. source: who created it. age: time since its last use,
 * in any unit. index: for the caller.
 */
struct claim {
	__u64 source;
	__s64 age;
	__u32 index;
	/* entries of the same source that are more recent */
	__u32 newer;
};

/* Sort the claims, those to evict first at the end. The sources with the most
 * entries lose their oldest ones, so that a source which creates many entries
 * does not affect the others. If there are more sources than entries to keep,
 * the oldest entries are at the end.
 */
void evict_order(struct claim *claims, size_t n);

#endif
