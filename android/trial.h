/* SPDX-License-Identifier: GPL-2.0-or-later */
/* One request through a server that is not in use yet: see trial.c. */
#ifndef TRIAL_H
#define TRIAL_H

/* SILENT: it was there but has not answered as one that has the key does. The end of
 * probe.c says the same.
 */
enum trial { TRIAL_OK, TRIAL_UNRESOLVED, TRIAL_UNREACHABLE, TRIAL_SILENT };

/* host: an address or a name. ms: how long it took, if it went well. */
enum trial trial(const char *host, const char *port, const char *key, int *ms);

#endif
