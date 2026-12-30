/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Waiting for the first unlock after boot, which makes the key available. See
 * unlocked.c.
 */
#ifndef UNLOCKED_H
#define UNLOCKED_H

#include <stdbool.h>

bool unlocked(void);
/* Reload the service after the phone has been unlocked. No effect if it is
 * unlocked already, because the key is missing for another reason then. Called
 * in the daemon.
 */
void unlocked_wait(void);
/* body of the waiting process */
void unlocked_wait_here(void);

#endif
