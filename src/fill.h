/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Conversion of the configuration into the maps of the programs. */
#ifndef FILL_H
#define FILL_H

#include "conf.h"

/* Load the programs with maps sized for the configuration, and fill the maps.
 * Frees the prefixes in c.
 */
void fill_load(struct conf *c);

#endif
