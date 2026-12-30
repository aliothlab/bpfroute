/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Resolving the names of the servers through the current network, see names.c.
 */
#ifndef NAMES_H
#define NAMES_H

#include <stdbool.h>

/* Start resolving. The addresses are written to HOSTS_PATH. */
void names_start(void);
/* Parse the error output of the resolver, which is a reason followed by the
 * name. Returns false if it has a different format.
 */
#define REASON_MAX 32
bool names_reason(const char *said, char reason[REASON_MAX]);
/* Resolve again, because the network may have changed. */
void names_ask(void);

#endif
