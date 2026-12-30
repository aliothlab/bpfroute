// SPDX-License-Identifier: GPL-2.0-or-later
#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include "journal.h"
#include "service.h"
#include "lib/log.h"

static bool is_address(const char *word, size_t n)
{
	char text[INET6_ADDRSTRLEN];
	struct in6_addr a;

	if (n >= sizeof(text))
		return false;
	memcpy(text, word, n);
	text[n] = '\0';
	return inet_pton(AF_INET, text, &a) == 1 ||
	       inet_pton(AF_INET6, text, &a) == 1;
}

/* Length of a word consisting of characters of addresses and names. */
static size_t word_length(const char *s)
{
	size_t n = 0;

	while (isalnum((unsigned char)s[n]) || (s[n] && strchr(".:-_", s[n])))
		n++;
	return n;
}

static void show_line(const char *s)
{
	bool server = false; /* previous word was "server" */
	const char *port;
	size_t n, m;

	while (*s) {
		n = word_length(s);
		if (!n) {
			putchar(*s++);
			continue;
		}
		/* remove trailing punctuation */
		for (m = n; m && strchr(".:", s[m - 1]); m--)
			;
		port = memrchr(s, ':', m);
		if (!strncmp(s + n, "//", 2)) {
			printf("<resolver>");
			m = strcspn(s, " ,;\n");
		} else if (is_address(s, m)) {
			printf("<address>");
		} else if (port && is_address(s, port - s)) {
			printf("<address>");
			m = port - s;
		} else if (server && memchr(s, '.', m)) {
			printf("<server>");
		} else {
			m = n;
			printf("%.*s", (int)n, s);
		}
		server = m == 6 && !strncmp(s, "server", m);
		s += m;
	}
}

static bool show_file(const char *path)
{
	FILE *f = fopen(path, "re");
	char *line = NULL;
	size_t size = 0;

	if (!f)
		return false;
	while (getline(&line, &size, f) > 0)
		show_line(line);
	free(line);
	fclose(f);
	return true;
}

void journal_show(void)
{
	bool old = show_file(LOG_OLD);

	if (!show_file(LOG_FILE) && !old)
		die(LOG_FILE ": %s", strerror(errno));
}
