/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What only can be read once the user has unlocked the phone after its start: see
 * unlocked.c.
 */
#ifndef UNLOCKED_H
#define UNLOCKED_H

#include <stdbool.h>

bool unlocked(void);
/* In the daemon: once it is, the service has the configuration read again. Nothing if
 * it already is, then what is missing does not come by itself.
 */
void unlocked_wait(void);
/* the process that waits */
void unlocked_wait_here(void);

#endif
