/* SPDX-License-Identifier: GPL-2.0-or-later */
/* One request through a server that is not in use yet: see trial.c. */
#ifndef TRIAL_H
#define TRIAL_H

/* SILENT: it was there but has not answered as one that has the key does. The
 * end of probe.c says the same.
 */
enum trial { TRIAL_OK, TRIAL_UNRESOLVED, TRIAL_UNREACHABLE, TRIAL_SILENT };

#include "names.h"

struct server;

/* ms: how long it took, if it went well. reason: why it is not resolved, or
 * empty.
 */
enum trial trial(const struct server *server, const char *key, int *ms,
		 char reason[REASON_MAX]);

/* src/ss/main.c, when probe.c has it. */
int shadowsocks_main(int argc, char **argv);

#endif
