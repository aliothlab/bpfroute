/* SPDX-License-Identifier: GPL-2.0-or-later */
/* State that outlives the daemon, see state.c. */
#ifndef STATE_H
#define STATE_H

#include <limits.h>
#include <net/if.h>
#include <linux/types.h>
#include "bpf/abi.h"

enum { LOCAL_UNTOUCHED, LOCAL_WAS_OFF, LOCAL_WAS_ON };

/* A mark and the routing table that it selects. oifname: the only interface the
 * table leads to, empty for the one that delivers packets to the proxies. gen:
 * see struct outbound. Unused if mark is 0.
 */
struct path {
	char name[OUT_NAME];
	char oifname[IF_NAMESIZE];
	__u32 mark;
	__u32 table;
	__u32 gen;
};

/* Policy routing of a configuration. The rules use priority and, for outbounds
 * with an interface, the next one.
 */
#define PROXY_PATH OUT_MAX

struct routing {
	__u32 priority;
	struct path paths[OUT_MAX + 1];
};

/* State left by a previous run. now belongs to the attached programs; before
 * still has to be removed after the previous programs are detached. digest: see
 * struct conf.
 */
struct state {
	__u32 abi;
	__u16 relay_port;
	__u8 accept_local;
	__u8 pad;
	__u64 digest;
	char config[PATH_MAX];
	struct routing now, before;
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
