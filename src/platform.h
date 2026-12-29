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

/* What system(essential) means besides what the programs of this system see in a
 * packet: any of these conditions, each with one value. The list ends as that one.
 */
struct essential {
	const char *condition;
	const char *value;
};

extern const struct essential essential[];

/* Whether a file with a key may belong to this user, besides root and who runs this. */
bool platform_owns_key(__u32 uid);
/* Whether this file with a key may come later. Until then nobody is served by the
 * outbound that it is for.
 */
bool platform_key_comes(const char *file);

/* Whom a program of this system can ask besides an address, for a server_resolver.
 * Returns the host in it, or NULL if this is no such thing.
 */
const char *platform_resolver(const char *url);

/* before the file is read */
void platform_defaults(struct conf *c);

#endif
