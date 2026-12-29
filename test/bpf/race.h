/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RACE_H
#define RACE_H

#include <linux/types.h>

/* what is done to a table that grows, in this order */
enum { PUT, FIND, TAKE };

#define WORDS 14

struct words {
	__u32 key;
	__u32 word[WORDS];
	__u32 pad;
};

#endif
