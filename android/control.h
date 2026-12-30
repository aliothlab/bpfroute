/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Requests from commands to the running daemon, which are answered once they
 * are complete. See control.c.
 */
#ifndef CONTROL_H
#define CONTROL_H

#include <stdbool.h>

/* Start accepting requests. They are processed by the event loop of the daemon.
 */
void control_start(void);
/* Apply changed app lists. Returns true once they are in use, or false if no
 * daemon is running. Exits with an error if the daemon fails to apply them.
 */
bool control_apps_changed(void);
/* Ask the daemon to test the server, see doubt.h. */
void control_doubt(void);

#endif
