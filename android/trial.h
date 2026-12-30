/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Test request through a server, see trial.c. */
#ifndef TRIAL_H
#define TRIAL_H

/* SILENT: connected, but without a valid response, for example because the key
 * is wrong. Also used at the end of probe.c.
 */
enum trial { TRIAL_OK, TRIAL_UNRESOLVED, TRIAL_UNREACHABLE, TRIAL_SILENT };

#include "names.h"

struct server;

/* ms: duration if successful. reason: why the name could not be resolved, or
 * empty.
 */
enum trial trial(const struct server *server, const char *key, int *ms,
		 char reason[REASON_MAX]);

/* main() of src/ss/main.c, renamed by probe.c */
int shadowsocks_main(int argc, char **argv);

#endif
