/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Differences in the configuration between the platforms. The parser contains
 * the syntax for all platforms, and reports words that do not exist on the
 * current one as unknown.
 */
#ifndef PLATFORM_H
#define PLATFORM_H

#include "conf.h"

/* what: section, block or kind of the word. The last entry has no name. */
struct missing {
	const char *what;
	const char *name;
};

extern const struct missing missing[];

/* Conditions of system(essential), in addition to those checked by the programs
 * of the platform. Any of them is sufficient. The last entry has no condition.
 */
struct essential {
	const char *condition;
	const char *value;
};

extern const struct essential essential[];

/* Whether a key file may be owned by this user, besides root and the user
 * running the program.
 */
bool platform_owns_key(__u32 uid);
/* Whether a missing key file may appear later. Until then, the outbound that
 * uses it rejects its connections.
 */
bool platform_key_comes(const char *file);

/* Parse the URL of an encrypted resolver for server_resolver. Returns its host,
 * or NULL if it is not a valid URL.
 */
const char *platform_resolver(const char *url);

/* set defaults before the file is parsed */
void platform_defaults(struct conf *c);

#endif
