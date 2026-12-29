// SPDX-License-Identifier: GPL-2.0-or-later
/* What the configuration says, for whoever asks: see conf.h. */
#include <string.h>
#include "conf.h"

const struct conf *conf;

bool conf_ifname_matches(const char *pattern, const char *ifname)
{
	size_t n = strlen(pattern) - 1;

	return pattern[n] == '*' ? !strncmp(pattern, ifname, n) :
				   !strcmp(pattern, ifname);
}

bool conf_in_lan(const struct conf *c, const char *ifname)
{
	size_t i;

	for (i = 0; i < c->nlans; i++)
		if (conf_ifname_matches(c->lans[i], ifname))
			return true;
	return false;
}

__u64 conf_ifname_bits(const struct conf *c, const char *ifname)
{
	__u64 bits = 0;
	size_t i;

	for (i = 0; i < c->nifs; i++)
		if (conf_ifname_matches(c->ifs[i].name, ifname))
			bits |= c->ifs[i].bits;
	return bits;
}

__u8 conf_route(const struct conf *c, __u64 bits)
{
	int i;

	for (i = 0; i < c->nroutes; i++)
		if ((bits & c->routes[i].match) == c->routes[i].match)
			return c->routes[i].out;
	return OUT_REJECT;
}

struct conf_in *conf_find_in(const struct conf *c, const char *name)
{
	size_t i;

	for (i = 0; i < c->nins; i++)
		if (!strcmp(c->ins[i].name.s, name))
			return &c->ins[i];
	return NULL;
}

int conf_find_out(const struct conf *c, const char *name)
{
	int i;

	for (i = 0; i < c->nouts; i++)
		if (!strcmp(c->outs[i].name, name))
			return i;
	return -1;
}

/* FNV-1a */
void conf_note_text(struct conf *c, const char *s, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		c->digest = (c->digest ^ (__u8)s[i]) * 0x100000001b3ull;
}
