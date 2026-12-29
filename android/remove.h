/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The end of it all: the module comes with the app of the phone and goes with
 * it.
 */
#ifndef REMOVE_H
#define REMOVE_H

/* Stops it, removes what the app has written and has KernelSU remove the module
 * when the phone starts again. What the user has written stays.
 */
void remove_module(void);
/* What the app has written, once nothing runs. */
void remove_files(void);
/* remove_module() if the app is gone for good and nothing works without it. */
void remove_orphan(void);
/* In the daemon, whenever the packages are others: has another process do so.
 */
void remove_look(void);

#endif
