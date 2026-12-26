// SPDX-License-Identifier: GPL-2.0-only
#include <arpa/inet.h>
#include <stdio.h>
#include "../../src/conf.h"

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
	for (i = 2; i < argc; i++)
		printf("%s %016llx\n", argv[i],
		       (unsigned long long)conf_domain_bits(&c, argv[i]));
	return 0;
}
