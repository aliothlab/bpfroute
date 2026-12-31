/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Mapping between apps and UIDs, see apps.c. */
#ifndef APPS_H
#define APPS_H

#include <stdbool.h>
#include "conf.h"

/* Write the apps of the configuration to the maps, and keep them up to date. */
void apps_start(void);
/* Apply changed lists. If they cannot be read, logs an error, keeps the
 * previous state and returns false.
 */
bool apps_changed(void);
/* Another condition of a UID has changed, see settings.h. */
void apps_again(void);
/* Call each() for all apps of a list. A missing file is treated as empty.
 * Returns false and sets errno if it cannot be read.
 */
bool apps_in(const struct app_set *set,
	     void (*each)(void *ctx, const struct app_bits *app), void *ctx);
/* Call each() for all packages with their app ID. Returns false and sets errno
 * on failure.
 */
bool apps_installed(void (*each)(void *ctx, const char *name, __u32 uid),
		    void *ctx);
/* Same, with the list of supplementary groups, such as "3003,1015" or "none".
 */
bool apps_listed(void (*each)(void *ctx, const char *name, __u32 uid,
			      const char *groups),
		 void *ctx);
/* Call each() for all users of the phone. */
void apps_users(void (*each)(void *ctx, int user), void *ctx);
/* Log apps that are not installed or share their UID with others. */
void apps_check(const struct conf *c);
/* Name of the app with this UID, valid until the next call. */
const char *app_name(__u32 uid);

#endif
