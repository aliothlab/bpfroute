/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the configuration is in the tables of the programs. */
#ifndef FILL_H
#define FILL_H

#include "conf.h"

/* Loads the programs, with tables as large as the configuration needs, and fills
 * these. The prefixes of the configuration are gone afterwards.
 */
void fill_load(struct conf *c);

#endif
