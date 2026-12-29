// SPDX-License-Identifier: GPL-2.0-or-later
/* ifname-check: random lists of names of interfaces, with and without a * at
 * the end, in lan and iifname(). Whether the file is taken, and what it says of
 * every short name there is, compared with fnmatch(3) on each entry in turn.
 */
#include <fnmatch.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../../src/parse.h"

#define ENTRIES 6
#define DIFFERS 3

static const char letters[] = "ab-";
static char names[400][IF_NAMESIZE];
static int nnames;
static char lans[ENTRIES][IF_NAMESIZE], ifs[ENTRIES][IF_NAMESIZE];
static int nlans, nifs;

/* all names of up to five of these letters: longer than any entry */
static void all_names(const char *begin)
{
	size_t n = strlen(begin);
	const char *l;

	for (l = letters; n < 5 && *l; l++) {
		snprintf(names[nnames], sizeof(names[0]), "%s%c", begin, *l);
		all_names(names[nnames++]);
	}
}

static void random_entry(char *s)
{
	int n = 1 + random() % 3;

	while (n--)
		*s++ = letters[random() % (sizeof(letters) - 1)];
	if (random() % 2)
		*s++ = '*';
	*s = '\0';
}

static bool stands_for(const char *entry, const char *name)
{
	return !fnmatch(entry, name, FNM_NOESCAPE);
}

static bool share_a_name(const char *a, const char *b)
{
	int i;

	for (i = 0; i < nnames; i++)
		if (stands_for(a, names[i]) && stands_for(b, names[i]))
			return true;
	return false;
}

static bool covers(const char *a, const char *b)
{
	int i;

	for (i = 0; i < nnames; i++)
		if (stands_for(b, names[i]) && !stands_for(a, names[i]))
			return false;
	return true;
}

/* what is wrong with the lists, as the message has it, or NULL */
static const char *mistake(void)
{
	bool found;
	int i, k;

	for (i = 0; i < nlans; i++)
		for (k = 0; k < i; k++)
			if (share_a_name(lans[i], lans[k]))
				return strcmp(lans[i], lans[k]) ? "overlap" :
								  "duplicate";
	for (i = 0; i < nifs; i++) {
		for (k = 0, found = false; k < nlans; k++)
			found |= covers(lans[k], ifs[i]);
		if (!found)
			return "is not in lan";
	}
	return NULL;
}

static void write_conf(const char *path)
{
	FILE *f = fopen(path, "w");
	int i;

	if (!f)
		abort();
	fprintf(f, "global {\n\tlan = %s", lans[0]);
	for (i = 1; i < nlans; i++)
		fprintf(f, ", %s", lans[i]);
	fprintf(f, "\n}\noutbound {\n\tone {\n\t\ttype = direct\n"
		   "\t\tdns = 192.0.2.1\n\t}\n}\nroute {\n");
	for (i = 0; i < nifs; i++)
		fprintf(f, "\tiifname(%s) -> one\n", ifs[i]);
	fprintf(f, "\tfinal -> one\n}\n");
	if (fclose(f))
		abort();
}

static int compare(const char *path)
{
	static struct conf c;
	__u64 bits, want;
	bool in, want_in;
	int i, k;

	conf_read(path, &c);
	for (i = 0; i < nnames; i++) {
		for (k = 0, want_in = false; k < nlans; k++)
			want_in |= stands_for(lans[k], names[i]);
		for (k = 0, want = 0; k < nifs; k++)
			if (stands_for(ifs[k], names[i]))
				want |= c.routes[k].match;
		in = conf_in_lan(&c, names[i]);
		bits = conf_ifname_bits(&c, names[i]);
		if (in != want_in || bits != want) {
			printf("# FAIL %s: in lan %d, not %d; %llx, not %llx\n",
			       names[i], in, want_in, bits, want);
			return DIFFERS;
		}
	}
	return 0;
}

/* Whether the file is taken or refused as it should be. */
static bool judged(const char *path, const char *said)
{
	const char *want = mistake();
	char text[400] = "";
	int status;
	FILE *f;

	fflush(stdout);
	if (!fork()) {
		if (!freopen(said, "w", stderr))
			abort();
		exit(compare(path));
	}
	wait(&status);
	f = fopen(said, "r");
	if (!f)
		abort();
	text[fread(text, 1, sizeof(text) - 1, f)] = '\0';
	fclose(f);
	if (want ? WIFEXITED(status) && WEXITSTATUS(status) == 1 &&
			    strstr(text, want) :
		   !status)
		return true;
	printf("# FAIL %s: status %d %s\n", want ?: "good", status, text);
	return false;
}

int main(void)
{
	char path[] = "/tmp/ifname-check.XXXXXX";
	char said[] = "/tmp/ifname-check.XXXXXX";
	int one = mkstemp(path), two = mkstemp(said), round, i;
	int taken = 0, refused = 0;
	bool ok = true;

	if (one < 0 || two < 0)
		return 2;
	srandom(1);
	all_names("");
	for (round = 0; round < 3000 && ok; round++) {
		nlans = 1 + random() % ENTRIES / 2;
		nifs = random() % ENTRIES;
		for (i = 0; i < nlans; i++)
			random_entry(lans[i]);
		for (i = 0; i < nifs; i++)
			random_entry(ifs[i]);
		write_conf(path);
		ok = judged(path, said);
		if (mistake())
			refused++;
		else
			taken++;
	}
	unlink(path);
	unlink(said);
	ok = ok && taken > 300 && refused > 300;
	printf("%s [CONF-17] %d lists taken, %d refused\n",
	       ok ? "ok" : "not ok", taken, refused);
	return !ok;
}
