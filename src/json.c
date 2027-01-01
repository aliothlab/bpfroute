// SPDX-License-Identifier: GPL-2.0-or-later
#include <stdarg.h>
#include <stdio.h>
#include "json.h"

void jraw(struct js *j, const char *fmt, ...)
{
	size_t room = sizeof(j->b) - j->n;
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = vsnprintf(j->b + j->n, room, fmt, ap);
	va_end(ap);
	if (r < 0 || (size_t)r >= room)
		j->cut = true;
	if (r > 0)
		j->n += (size_t)r < room ? (size_t)r : room - 1;
}

void jstr(struct js *j, const char *s)
{
	unsigned char c;

	if (!s || !*s) {
		jraw(j, "null");
		return;
	}
	jraw(j, "\"");
	for (; *s && j->n + 8 < sizeof(j->b); s++) {
		c = (unsigned char)*s;
		if (c == '"' || c == '\\')
			jraw(j, "\\%c", c);
		else if (c < 0x20)
			jraw(j, "\\u%04x", c);
		else
			j->b[j->n++] = *s;
	}
	j->b[j->n] = 0;
	if (*s)
		j->cut = true;
	jraw(j, "\"");
}

void jtext(struct js *j, const char *key, const char *s)
{
	jraw(j, ",\"%s\":", key);
	jstr(j, s);
}

void jnum(struct js *j, const char *key, bool known, unsigned int n)
{
	if (known)
		jraw(j, ",\"%s\":%u", key, n);
	else
		jraw(j, ",\"%s\":null", key);
}

void jbool(struct js *j, const char *key, bool v)
{
	jraw(j, ",\"%s\":%s", key, v ? "true" : "false");
}
