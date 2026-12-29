/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Management of the programs in the kernel, see load.c. The functions are
 * listed in the order in which the daemon calls them.
 */
#ifndef LOAD_H
#define LOAD_H

#include "conf.h"

/* take over the state of a previous run */
void prog_recover(void);
/* Block new connections of this host until ready, unless disabled in the
 * configuration.
 */
void prog_block_until_ready(const char *config);
/* Load the programs. Reorders the outbounds of c and frees its prefixes. */
void prog_load(struct conf *c, const char *config);
void prog_attach_all(void);
/* close the descriptors in a child process */
void prog_release(void);
/* Restore the state before the first start. */
void prog_unload(void);

#endif
