// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "address.h"
#include "hosts.h"

#define SPACE " \t\r\n"

/* Lines without a valid address, such as those with a scope ID, are ignored. */
static bool line_has(char *line, const char *name, struct ip *ip)
{
	char *word, *rest;
	struct ip addr;

	*strchrnul(line, '#') = '\0';
	word = strtok_r(line, SPACE, &rest);
	if (!word || !ip_parse(word, &addr))
		return false;
	while ((word = strtok_r(NULL, SPACE, &rest)))
		if (!strcasecmp(word, name)) {
			*ip = addr;
			return true;
		}
	return false;
}

bool hosts_find(const char *path, const char *name, struct ip *ip)
{
	FILE *f = fopen(path, "re");
	bool found = false;
	char *line = NULL;
	size_t size = 0;

	if (!f)
		return false;
	while (!found && getline(&line, &size, f) >= 0)
		found = line_has(line, name, ip);
	free(line);
	fclose(f);
	return found;
}
