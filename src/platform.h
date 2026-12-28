/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the configuration of this system does not have, and what it need not say.
 * The parser knows all there is on any system. A word that means nothing on
 * this one is as unknown there as one that means nothing anywhere.
 */
#ifndef PLATFORM_H
#define PLATFORM_H

#include "conf.h"

/* what: the section or the block that the word stands in, or what kind of word it
 * is. The list ends with one without a name.
 */
struct missing {
	const char *what;
	const char *name;
};

extern const struct missing missing[];

/* before the file is read */
void platform_defaults(struct conf *c);

#endif
