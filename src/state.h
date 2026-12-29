/* SPDX-License-Identifier: GPL-2.0-or-later */
/* State that outlives the daemon, see state.c. */
#ifndef STATE_H
#define STATE_H

#include <limits.h>
#include <net/if.h>
#include <linux/types.h>
#include "bpf/abi.h"

enum { LOCAL_UNTOUCHED, LOCAL_WAS_OFF, LOCAL_WAS_ON };

/* policy routing rule and routes of a configuration, unused if table is 0 */
struct routing {
	__u32 mark;
	__u32 priority;
	__u32 table;
};

/* Interface of an outbound, with the policy routing rule and table for it. The
 * next priority is used as well. Unused if mark is 0. gen: see struct outbound.
 */
struct exit_routing {
	char name[OUT_NAME];
	char oifname[IF_NAMESIZE];
	__u32 priority;
	__u32 mark;
	__u32 table;
	__u32 gen;
};

/* State left by a previous run of any version. now belongs to the attached
 * programs; before still has to be removed after the previous programs are
 * detached. digest: see struct conf.
 */
struct state {
	__u32 abi;
	struct routing now, before;
	__u16 relay_port;
	__u8 accept_local;
	__u8 pad;
	__u64 digest;
	char config[PATH_MAX];
	/* same as now and before; older versions wrote the file without these
	 */
	struct exit_routing exits[OUT_MAX], exits_before[OUT_MAX];
};

/* all zeros if there is none or it cannot be read by this version */
struct state state_read(void);
void state_write(const struct state *state);

/* Whether a previous run left maps that this version can use. */
bool state_holds(const struct state *state);

/* Ensure that only one daemon is running, and make existing pins available
 * under PIN_DIR.
 */
void state_open(void);
/* Remove all pins. */
void state_remove(void);

/* Wait during shutdown until the other processes have exited. systemd is
 * already gone at that point, and has asked all processes to exit.
 */
void state_outlast(void);

#endif
