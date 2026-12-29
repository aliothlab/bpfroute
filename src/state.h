/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What outlives the daemon: see state.c. */
#ifndef STATE_H
#define STATE_H

#include <limits.h>
#include <net/if.h>
#include <linux/types.h>
#include "bpf/abi.h"

enum { LOCAL_UNTOUCHED, LOCAL_WAS_OFF, LOCAL_WAS_ON };

/* the routing rule and the routes of a configuration, none if table is 0 */
struct routing {
	__u32 mark;
	__u32 priority;
	__u32 table;
};

/* The interface that an outbound has for itself, and the rule and the table that
 * lead there; the next priority is taken as well. None if mark is 0. gen: as in
 * struct outbound.
 */
struct exit_routing {
	char name[OUT_NAME];
	char oifname[IF_NAMESIZE];
	__u32 priority;
	__u32 mark;
	__u32 table;
	__u32 gen;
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
	/* as now and before; a version that had none of it wrote no more than the
	 * lines above
	 */
	struct exit_routing exits[OUT_MAX], exits_before[OUT_MAX];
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
