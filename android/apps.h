/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Which app has which number: see apps.c. */
#ifndef APPS_H
#define APPS_H

#include <stdbool.h>
#include "conf.h"

/* Those that the configuration names, in the tables of the programs from now on. */
void apps_start(void);
/* Says which of them are not installed and which share their number with others. */
void apps_check(const struct conf *c);
/* What a number stands for, good until the next call. */
const char *app_name(__u32 uid);

#endif
