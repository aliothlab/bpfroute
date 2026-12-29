/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the user has set in "Private DNS": see settings.c. */
#ifndef SETTINGS_H
#define SETTINGS_H

#include <stdbool.h>

/* Asks for it, and once more whenever a setting changes. */
void settings_start(void);
void settings_check(void);
/* Nobody is named there: the system may ask without encryption as well. This holds
 * until something else is known.
 */
bool settings_private_dns_automatic(void);

#endif
