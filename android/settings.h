/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Private DNS setting, see settings.c. */
#ifndef SETTINGS_H
#define SETTINGS_H

#include <stdbool.h>

/* Read the setting, and again whenever it changes. */
void settings_start(void);
void settings_check(void);
/* Whether Private DNS is off or automatic, so that the system also sends
 * unencrypted queries. This is the default until the setting is known.
 */
bool settings_private_dns_automatic(void);

#endif
