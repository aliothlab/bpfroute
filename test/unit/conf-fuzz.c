// SPDX-License-Identifier: GPL-2.0-or-later
/* conf-fuzz DIR ROUNDS: mutate the files in DIR at random. Each result has to
 * be accepted, or rejected with a line number.
 */
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../../src/parse.h"
#include "../../src/domain.h"
#include "../../src/lib/compiler.h"
#include "../../src/lib/log.h"

#define TEXTS 1000
#define KEY "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

static char key[32] = "/tmp/conf-fuzz-key.XXXXXX";
static char *texts[TEXTS];
static size_t ntexts;

static void take(const char *dir, const char *file)
{
	char path[4096], line[1024], *text;
	size_t size = 0;
	FILE *f, *out;
	char *at;

	snprintf(path, sizeof(path), "%s/%s", dir, file);
	f = fopen(path, "r");
	out = open_memstream(&text, &size);
	if (!f || !out)
		abort();
	while (fgets(line, sizeof(line), f)) {
		at = strstr(line, "KEYS/good");
		if (at) {
			fprintf(out, "%.*s%s%s", (int)(at - line), line, key,
				at + 9);
			continue;
		}
		at = strstr(line, "DIR/");
		if (at)
			fprintf(out, "%.*s%s/%s", (int)(at - line), line, dir,
				at + 4);
		else
			fputs(line, out);
	}
	fclose(f);
	fclose(out);
	if (ntexts == TEXTS)
		abort();
	if (size)
		texts[ntexts++] = text;
	else
		free(text);
}

static size_t change(char *text, size_t n, size_t room)
{
	static const char *const pieces[] = {
		"{",	      "}",     "(",	  ")",	    "->",
		"&&",	      "@",     ",",	  "=",	    "\n",
		"\t",	      "final", "domain(", "daddr(", "::/0",
		"0.0.0.0/33", "65536", "reject",  "file(",  "\"",
		"#",	      "\377",  "unit(",	  "dns",    "route {",
	};
	const char *piece;
	size_t at, from, len;

	at = random() % n;
	switch (random() % 4) {
	case 0:
		text[at] = random();
		return n;
	case 1:
		len = random() % 40;
		if (len > n - at)
			len = n - at;
		memmove(text + at, text + at + len, n - at - len);
		return n - len ? n - len : 1;
	case 2:
		piece = pieces[random() % ARRAY_SIZE(pieces)];
		len = strlen(piece);
		if (n + len > room)
			return n;
		memmove(text + at + len, text + at, n - at);
		memcpy(text + at, piece, len);
		return n + len;
	default:
		from = random() % n;
		len = random() % 80;
		if (len > n - from)
			len = n - from;
		if (len > n - at)
			len = n - at;
		memmove(text + at, text + from, len);
		return n;
	}
}

int main(int argc, char **argv)
{
	static char text[1 << 16], said[4096];
	char path[] = "/tmp/conf-fuzz.XXXXXX";
	int i, rounds, status, bad = 0, taken = 0, fd = mkstemp(path),
			       k_fd = mkstemp(key);
	bool whole;
	static struct conf c;
	struct dirent *e;
	size_t n, k;
	ssize_t got;
	pid_t pid;
	int p[2];
	DIR *d;

	d = argc == 3 ? opendir(argv[1]) : NULL;
	if (!d || fd < 0 || dprintf(k_fd, KEY "\n") < 0)
		return 2;
	log_init("bpfroute", false, LOG_WARNING);
	while ((e = readdir(d)))
		if (strstr(e->d_name, ".conf"))
			take(argv[1], e->d_name);
	closedir(d);
	rounds = atoi(argv[2]);
	srandom(1);
	for (i = 0; i < rounds && bad < 5; i++) {
		n = strlen(texts[i % ntexts]);
		memcpy(text, texts[i % ntexts], n);
		for (k = 1 + random() % 4; k; k--)
			n = change(text, n, sizeof(text));
		if (ftruncate(fd, 0) || pwrite(fd, text, n, 0) != (ssize_t)n ||
		    pipe(p))
			abort();
		fflush(stdout);
		pid = fork();
		if (!pid) {
			dup2(p[1], 2);
			close(p[0]);
			conf_read(path, &c);
			domain_bits(&c, "www.example.com");
			_exit(0);
		}
		close(p[1]);
		for (k = 0;
		     (got = read(p[0], said + k, sizeof(said) - 1 - k)) > 0;)
			k += got;
		said[k] = '\0';
		close(p[0]);
		waitpid(pid, &status, 0);
		whole = !memchr(text, 0, n);
		if (whole && WIFEXITED(status) && !WEXITSTATUS(status)) {
			taken++;
		} else if (!WIFEXITED(status) || WEXITSTATUS(status) != 1 ||
			   strncmp(said, "bpfroute: config: ", 18)) {
			bad++;
			printf("# FAIL round %d: status %d: %s\n", i, status,
			       said);
		}
	}
	unlink(path);
	unlink(key);
	printf("%s [CONF-03] %d random files, %d of them valid\n",
	       bad ? "not ok" : "ok", i, taken);
	return bad != 0;
}
