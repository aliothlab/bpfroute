/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Management of the programs in the kernel, see load.c. The functions are
 * listed in the order in which the daemon calls them.
 */
#ifndef LOAD_H
#define LOAD_H

#include <stdbool.h>
#include <time.h>
#include "conf.h"

/* Exits with an error message if the kernel is not supported. */
void prog_check_kernel(void);
/* Same, and also tests whether the kernel accepts the programs. Nothing stays
 * loaded.
 */
void prog_try(void);
/* whether programs of a previous run are attached */
bool prog_attached(void);
/* Same, including those of other versions. */
bool prog_there(void);
/* Current time in seconds since boot, as used in the maps. */
__u32 since_start(void);
/* Wall-clock time when the user started the service, 0 if it is not running. */
time_t prog_since(void);
/* Time of the last "flows clear" in seconds since boot. Earlier flows are not
 * shown.
 */
__u32 prog_cleared(void);
void prog_clear(__u32 now);
/* Exits with an error message if a rule with lan-only is not at the start of
 * route, among the rules that only depend on the sender.
 */
void prog_check_rules(const struct conf *c);
/* Reset the error counters after an update, because they belong to the previous
 * version.
 */
void prog_count_again(void);
/* Load the programs. This releases the prefixes of c. held: there is no client,
 * and traffic for proxies is rejected.
 */
void prog_load(struct conf *c, bool held);
void prog_attach(void (*changed)(void));
/* close the descriptors in a child process */
void prog_release(void);
/* Restore the state before the first start. */
void prog_unload(void);

#endif
