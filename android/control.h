/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the commands ask of the daemon that is running, and hear at once whether
 * it is done: see control.c.
 */
#ifndef CONTROL_H
#define CONTROL_H

#include <stdbool.h>

/* The daemon hears from now on, and answers once it runs its loop. */
void control_start(void);
/* The lists of apps are others now. True: they hold. False if nothing runs that
 * would have to know. It ends the program if the daemon does not do it.
 */
bool control_apps_changed(void);
/* There is a doubt whether the server answers. */
void control_doubt(void);

#endif
