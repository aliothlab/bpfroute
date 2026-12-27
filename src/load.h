/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What this program keeps in the kernel, from start to stop: see load.c. In the
 * order in which the daemon calls them.
 */
#ifndef LOAD_H
#define LOAD_H

/* what a run before has left goes on from here */
void prog_recover(void);
/* Nothing of this host leaves undecided, if the configuration wants it so. */
void prog_block_until_ready(const char *config);
void prog_load(const char *config);
void prog_attach_all(void);
/* what a child has of the programs is given back */
void prog_release(void);
/* Everything is as it was before the first start. */
void prog_unload(void);

#endif
