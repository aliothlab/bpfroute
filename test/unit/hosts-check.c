// SPDX-License-Identifier: GPL-2.0-or-later
/* hosts-check: address lookup by name in files in hosts(5) format. */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "../../src/address.h"
#include "../../src/hosts.h"
#include "../../src/lib/compiler.h"
#include "../../src/lib/strscpy.h"

static char path[32] = "/tmp/hosts-check.XXXXXX";
static int failed;

static void write_file(const char *text, size_t n)
{
	FILE *f = fopen(path, "w");

	if (!f || fwrite(text, 1, n, f) != n || fclose(f))
		abort();
}

/* want is NULL if the name must not be found */
static void check(const char *what, const char *text, const char *name,
		  const char *want)
{
	struct ip ip, wanted;
	bool found, good;

	memset(&ip, 1, sizeof(ip));
	wanted = ip;
	write_file(text, strlen(text));
	if (want && !ip_parse(want, &wanted))
		abort();
	found = hosts_find(path, name, &ip);
	good = found == !!want && !memcmp(&ip, &wanted, sizeof(ip));
	failed += !good;
	printf("%s [HOST-01] %s\n", good ? "ok" : "not ok", what);
}

int main(void)
{
	int fd = mkstemp(path), i, rounds = 0;
	char noise[4096], *line;
	size_t n, k;
	struct ip ip;

	if (fd < 0)
		return 2;
	close(fd);
	check("a line", "192.0.2.1 vps\n", "vps", "192.0.2.1");
	check("IPv6", "2001:db8::1\tvps\n", "vps", "2001:db8::1");
	check("the last line has no end", "192.0.2.1 vps", "vps", "192.0.2.1");
	check("one name of several", "192.0.2.1  one two\tvps three\n", "vps",
	      "192.0.2.1");
	check("the first line of two", "2001:db8::1 vps\n192.0.2.1 vps\n",
	      "vps", "2001:db8::1");
	check("the other way round", "192.0.2.1 vps\n2001:db8::1 vps\n", "vps",
	      "192.0.2.1");
	check("a line that is a comment", "#192.0.2.1 vps\n2001:db8::1 vps\n",
	      "vps", "2001:db8::1");
	check("a name behind a #", "192.0.2.1 one # vps\n", "vps", NULL);
	check("a # right behind the name", "192.0.2.1 vps# main\n", "vps",
	      "192.0.2.1");
	check("space before the address, a line of Windows",
	      "  192.0.2.1 vps\r\n", "vps", "192.0.2.1");
	check("upper case in the file", "192.0.2.1 VPS.Example\n",
	      "vps.example", "192.0.2.1");
	check("a longer name", "192.0.2.1 vps2 myvps vps.example\n", "vps",
	      NULL);
	check("an address without a name", "192.0.2.1\n", "vps", NULL);
	check("the address is not the name", "192.0.2.1 vps\n", "192.0.2.1",
	      NULL);
	check("a line that is no address is passed over",
	      "192.0.2 vps\nfe80::1%lo vps\nvps vps\n192.0.2.1 vps\n", "vps",
	      "192.0.2.1");
	check("an empty file", "", "vps", NULL);

	/* a line longer than any buffer, with the name at the end */
	line = malloc(1 << 20);
	if (!line)
		return 2;
	memset(line, 'x', 1 << 20);
	memcpy(line, "192.0.2.1 ", 10);
	strscpy(line + (1 << 20) - 5, " vps", 5);
	check("a line of a mebibyte", line, "vps", "192.0.2.1");
	free(line);

	srandom(1);
	for (i = 0; i < 20000; i++) {
		static const char *const words[] = {
			"192.0.2.1", "::1", "vps", "vps", " ",	  " ", "\t",
			"\n",	     "\r",  "#",   ".",	  "\377", "1", "",
		};

		/* an empty word stands for a NUL byte */
		for (n = 0; n < sizeof(noise) - 16 && random() % 40;) {
			k = random() % ARRAY_SIZE(words);
			strscpy(noise + n, words[k], sizeof(noise) - n);
			n += *words[k] ? strlen(words[k]) : 1;
		}
		write_file(noise, n);
		rounds += hosts_find(path, "vps", &ip);
	}
	printf("ok [HOST-01] 20000 random files read, %d have the name\n",
	       rounds);
	unlink(path);
	if (hosts_find(path, "vps", &ip))
		failed++;
	printf("%s [HOST-01] no file\n",
	       hosts_find(path, "vps", &ip) ? "not ok" : "ok");
	return failed != 0;
}
