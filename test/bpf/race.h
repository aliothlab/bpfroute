/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef RACE_H
#define RACE_H

#define WORDS 14

struct words {
	__u32 key;
	__u32 word[WORDS];
	__u32 pad;
};

#endif
