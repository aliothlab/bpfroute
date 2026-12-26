// SPDX-License-Identifier: GPL-2.0-only
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../src/conf.h"

/* The line of the rule for a connection to a port of an address that these names
 * were asked for, the last one last.
 */
static int rule_of(const struct conf *c, char *names, int port)
{
	char *name, *next = names;
	__u64 bits = 0, stay = 0;
	size_t n;
	int i;

	while ((name = strsep(&next, ","))) {
		bits = conf_domain_bits(c, name);
		stay |= bits & c->must;
	}
	bits |= stay;
	for (n = 0; n < c->nports; n++)
		if (c->ports[n].lo <= port && port <= c->ports[n].hi)
			bits |= c->ports[n].bits;
	for (i = 0; (c->routes[i].match & bits) != c->routes[i].match; i++)
		;
	return c->route_line[i];
}

int main(int argc, char **argv)
{
	static struct conf c;
	int i;

	if (argc < 2)
		return 2;
	conf_read(argv[1], &c);
	printf("outbounds %d routes %d dns %d nets %zu domains %zu\n", c.nouts,
	       c.nroutes, c.ndns, c.nnets, c.ndomains);
	for (i = 0; i < c.nroutes; i++)
		printf("route %016llx -> %u line %d\n",
		       (unsigned long long)c.routes[i].match, c.routes[i].out,
		       c.route_line[i]);
	for (i = 2; i + 1 < argc; i += 2)
		printf("line %d\n", rule_of(&c, argv[i], atoi(argv[i + 1])));
	return 0;
}
