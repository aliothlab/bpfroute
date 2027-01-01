/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Writing of JSON. */
#ifndef JSON_H
#define JSON_H

#include <stdbool.h>
#include <stddef.h>
#include "lib/compiler.h"

/* cut: the text did not fit */
struct js {
	char b[4096];
	size_t n;
	bool cut;
};

void __printf(2, 3) jraw(struct js *j, const char *fmt, ...);
/* A string, or null if it is empty or NULL. */
void jstr(struct js *j, const char *s);
/* A member of an object, which must not be the first. */
void jtext(struct js *j, const char *key, const char *s);
void jnum(struct js *j, const char *key, bool known, unsigned int n);
void jbool(struct js *j, const char *key, bool v);

#endif
