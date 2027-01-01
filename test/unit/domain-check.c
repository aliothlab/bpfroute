// SPDX-License-Identifier: GPL-2.0-or-later
/* domain-check: match random names against random domain lists from a
 * configuration, and compare with a linear search.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../../src/parse.h"
#include "../../src/domain.h"
#include "../../src/lib/compiler.h"
#include "../../src/lib/strscpy.h"

#define SETS 3

static char (*lists[SETS])[256];
static int sizes[SETS];

/* few letters, so that names often share a prefix or suffix */
static void random_name(char *s)
{
	static const char letters[] = "ab-_0";
	int labels = 1 + random() % 4, i, k;

	for (i = 0; i < labels; i++) {
		if (i)
			*s++ = '.';
		k = random() % 50 ? 1 + random() % 4 : 62;
		while (k--)
			*s++ = letters[random() % (sizeof(letters) - 1)];
	}
	*s = '\0';
}

static bool under(const char *name, const char *domain)
{
	size_t n = strlen(name), d = strlen(domain);

	return n >= d && !strcmp(name + n - d, domain) &&
	       (n == d || name[n - d - 1] == '.');
}

static void write_conf(const char *path)
{
	FILE *f = fopen(path, "w");
	int s, i;

	if (!f)
		abort();
	fprintf(f,
		"global {\n\tmark {\n\t\ttproxy = 1\n\t}\n"
		"\trule {\n\t\tpriority = 900\n\t\ttable = 100\n\t}\n}\n"
		"outbound {\n\tone {\n\t\ttype = direct\n\t\tdns = 192.0.2.1\n\t}\n"
		"\ttwo {\n\t\ttype = direct\n\t\tdns = 192.0.2.2\n\t}\n}\nset {\n");
	for (s = 0; s < SETS; s++) {
		fprintf(f, "\tdomain s%d {\n", s);
		for (i = 0; i < sizes[s]; i++)
			fprintf(f, "\t\t%s\n", lists[s][i]);
		fprintf(f, "\t}\n");
	}
	fprintf(f, "}\ndns {\n\tdport(53) -> hijack\n}\nroute {\n");
	for (s = 0; s < SETS; s++)
		fprintf(f, "\tdomain(@s%d) -> one\n", s);
	fprintf(f, "\tfinal -> two\n}\n");
	if (fclose(f))
		abort();
}

static int compare(const char *path)
{
	static struct conf c;
	char name[600];
	__u64 bits, want;
	int s, i, k;

	conf_read(path, &c);
	for (k = 0; k < 2000; k++) {
		s = random() % SETS;
		if (k % 2)
			random_name(name);
		else
			strscpy(name, lists[s][random() % sizes[s]],
				sizeof(name));
		if (k % 5 == 0)
			strscpy(name + strlen(name), ".b",
				sizeof(name) - strlen(name));
		bits = domain_bits(&c, name);
		for (s = 0, want = 0; s < SETS; s++)
			for (i = 0; i < sizes[s]; i++)
				if (under(name, lists[s][i])) {
					want |= c.routes[s].match;
					break;
				}
		if (bits != want) {
			printf("# FAIL %s: %llx, expected %llx\n", name, bits,
			       want);
			return 1;
		}
	}
	memset(name, 'a', sizeof(name) - 1);
	name[sizeof(name) - 1] = '\0';
	return domain_bits(&c, name) || domain_bits(&c, "");
}

int main(void)
{
	static const int some[] = { 1, 2, 5, 15, 16, 17, 31, 32, 33, 700 };
	char path[] = "/tmp/domain-check.XXXXXX";
	int fd = mkstemp(path), round, s, i, status, bad = 0;

	if (fd < 0)
		return 2;
	srandom(1);
	for (round = 0; round < 30 && !bad; round++) {
		for (s = 0; s < SETS; s++) {
			sizes[s] = some[random() % ARRAY_SIZE(some)];
			lists[s] = calloc(sizes[s], sizeof(*lists[s]));
			if (!lists[s])
				abort();
			for (i = 0; i < sizes[s]; i++)
				random_name(lists[s][i]);
		}
		write_conf(path);
		fflush(stdout);
		if (!fork())
			exit(compare(path));
		wait(&status);
		bad = status;
		for (s = 0; s < SETS; s++)
			free(lists[s]);
	}
	unlink(path);
	printf("%s [CONF-05] lookup of names in domain lists\n",
	       bad ? "not ok" : "ok");
	return bad != 0;
}
