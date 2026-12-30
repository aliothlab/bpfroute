/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Notification when a file is written or replaced. */
#ifndef WRITTEN_H
#define WRITTEN_H

#include <stdbool.h>
#include "lib/loop.h"

struct written {
	struct watch watch;
	const char *name;
	void (*again)(void);
};

/* Call again() from the event loop after each change. Returns false and sets
 * errno if the file cannot be watched.
 */
bool written_watch(struct written *w, const char *directory);

#endif
