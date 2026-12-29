/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Which app has which number: see apps.c. */
#ifndef APPS_H
#define APPS_H

#include <stdbool.h>
#include "conf.h"

/* Those that the configuration names, in the tables of the programs from now
 * on.
 */
void apps_start(void);
/* The lists are others now. False, and it is logged, if they cannot be read:
 * then what holds stays.
 */
bool apps_changed(void);
/* What else decides on the conditions of a number has changed: settings.h. */
void apps_again(void);
/* Each app of a list. False and errno if it cannot be read; one that is not
 * there is empty.
 */
bool apps_in(const struct app_set *set,
	     void (*each)(void *ctx, const struct app_bits *app), void *ctx);
/* Each package, with its number without that of a user. False and errno if that
 * cannot be read.
 */
bool apps_installed(void (*each)(void *ctx, const char *name, __u32 uid),
		    void *ctx);
/* The same, with the numbers of its groups, "3003,1015" or "none". */
bool apps_listed(void (*each)(void *ctx, const char *name, __u32 uid,
			      const char *groups),
		 void *ctx);
/* Says which of them are not installed and which share their number with
 * others.
 */
void apps_check(const struct conf *c);
/* What a number stands for, good until the next call. */
const char *app_name(__u32 uid);

#endif
