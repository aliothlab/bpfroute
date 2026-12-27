/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What outlives the daemon: see state.c. */
#ifndef STATE_H
#define STATE_H

#include <limits.h>
#include "daemon.h"

enum { LOCAL_UNTOUCHED, LOCAL_WAS_OFF, LOCAL_WAS_ON };

/* the routing rule and the routes of a configuration, none if table is 0 */
struct routing {
	__u32 mark;
	__u32 priority;
	__u32 table;
};

/* What a run of this program, of any version, left in the system. now: for the
 * programs of its configuration. before: what is still to be removed when those
 * of the one before are gone. digest: of the configuration, as in struct conf.
 */
struct state {
	__u32 abi;
	struct routing now, before;
	__u16 relay_port;
	__u8 accept_local;
	__u8 pad;
	__u64 digest;
	char config[PATH_MAX];
};

/* all zeros if there is none, or none that this program can read */
struct state state_read(void);
void state_write(const struct state *state);

/* Whether a run of this program left tables that this one can use. */
bool state_holds(const struct state *state);

/* One daemon at a time; what one before pinned is under PIN_DIR after this. */
void state_open(void);
/* Nothing of what is pinned is needed any more. */
void state_remove(void);

/* While the system goes down systemd is no more, and every process is asked to
 * end at once. This returns when the others have.
 */
void state_outlast(void);

#endif
