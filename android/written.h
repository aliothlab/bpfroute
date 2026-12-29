/* SPDX-License-Identifier: GPL-2.0-or-later */
/* A file that the system writes anew, or puts another one in the place of. */
#ifndef WRITTEN_H
#define WRITTEN_H

#include <stdbool.h>
#include "lib/loop.h"

struct written {
	struct watch watch;
	const char *name;
	void (*again)(void);
};

/* Calls again() whenever that has been done, from the loop. False and errno if it
 * cannot be seen.
 */
bool written_watch(struct written *w, const char *directory);

#endif
