// SPDX-License-Identifier: GPL-2.0-or-later
/* rule-check: random routes with blocks, &&, ||, parentheses and final.
 * Compares the outbound for every combination of conditions with a line-by-line
 * evaluation.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../../src/parse.h"

/* limited so that a __u64 has a bit for every combination */
#define CONDITIONS 6
#define ROUNDS 3000
#define OUTS 3

static const char *const outs[OUTS] = { "one", "two", "reject" };
static char text[8192];
static size_t len;

static void __printf(1, 2) put(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	len += vsnprintf(text + len, sizeof(text) - len, fmt, ap);
	va_end(ap);
	if (len >= sizeof(text))
		abort();
}

/* Conditions: the combinations they match, and the maximum number of rules they
 * expand to.
 */
struct expression {
	__u64 holds;
	int rules;
};

static struct expression expression(bool inside);

static struct expression operand(bool inside)
{
	struct expression e = { .rules = 1 };
	int condition = random() % CONDITIONS, truth;

	if (!inside && random() % 3 == 0) {
		put("(");
		e = expression(true);
		put(")");
		return e;
	}
	put("dport(%d)", condition + 1);
	for (truth = 0; truth < 1 << CONDITIONS; truth++)
		if (truth & 1 << condition)
			e.holds |= 1ull << truth;
	return e;
}

static struct expression expression(bool inside)
{
	struct expression any = { 0 }, all, one;

	for (;;) {
		all = operand(inside);
		while (random() % 5 < 2) {
			put(" && ");
			one = operand(inside);
			all.holds &= one.holds;
			all.rules *= one.rules;
		}
		any.holds |= all.holds;
		any.rules += all.rules;
		if (random() % 5 < 3)
			return any;
		put(" || ");
	}
}

/* Write a route and store its outbounds in leads. Returns false if it has too
 * many rules.
 */
static bool random_route(int leads[1 << CONDITIONS])
{
	int statements = 1 + random() % 5, lines, rules = 3, out, truth, i;
	struct expression outer, inner;
	__u64 open = ~0ull, here;

	len = 0;
	put("outbound {\n\tone {\n\t\ttype = direct\n\t\tdns = none\n\t}\n"
	    "\ttwo {\n\t\ttype = direct\n\t\tdns = none\n\t}\n}\nroute {\n"
	    /* use both outbounds */
	    "\tdport(7) -> one\n\tdport(7) -> two\n");
	while (statements--) {
		put("\t");
		outer = expression(false);
		lines = random() % 2 ? 1 + random() % 3 : 0;
		put(lines ? " {\n" : "");
		for (i = 0; i < lines || !lines; i++) {
			inner = (struct expression){ ~0ull, 1 };
			if (lines) {
				put("\t\t");
				if (i == lines - 1 && random() % 2)
					put("final");
				else
					inner = expression(false);
			}
			out = random() % OUTS;
			put(" -> %s\n", outs[out]);
			here = open & outer.holds & inner.holds;
			open &= ~here;
			rules += outer.rules * inner.rules;
			for (truth = 0; truth < 1 << CONDITIONS; truth++)
				if (here & 1ull << truth)
					leads[truth] = out;
			if (!lines)
				break;
		}
		put(lines ? "\t}\n" : "");
	}
	out = random() % OUTS;
	put("\tfinal -> %s\n}\n", outs[out]);
	for (truth = 0; truth < 1 << CONDITIONS; truth++)
		if (open & 1ull << truth)
			leads[truth] = out;
	return rules <= RULE_MAX;
}

static int compare(const char *path, const int leads[1 << CONDITIONS])
{
	static struct conf c;
	const char *got;
	int truth, i;
	__u64 bits;
	size_t n;

	conf_read(path, &c);
	for (truth = 0; truth < 1 << CONDITIONS; truth++) {
		for (n = 0, bits = 0; n < c.nports; n++)
			if (truth & 1 << (c.ports[n].lo - 1))
				bits |= c.ports[n].bits;
		for (i = 0; (c.routes[i].match & bits) != c.routes[i].match;
		     i++)
			;
		got = c.routes[i].out == OUT_REJECT ?
			      "reject" :
			      c.outs[c.routes[i].out].name;
		if (strcmp(got, outs[leads[truth]])) {
			printf("# FAIL with %d: %s, expected %s\n", truth, got,
			       outs[leads[truth]]);
			return 1;
		}
	}
	return 0;
}

int main(void)
{
	char path[] = "/tmp/rule-check.XXXXXX", *line, *rest = text;
	int leads[1 << CONDITIONS], fd = mkstemp(path), round, status = 0;

	if (fd < 0)
		return 2;
	srandom(1);
	for (round = 0; round < ROUNDS && !status; round++) {
		while (!random_route(leads))
			;
		if (ftruncate(fd, 0) ||
		    pwrite(fd, text, len, 0) != (ssize_t)len)
			abort();
		fflush(stdout);
		if (!fork())
			exit(compare(path, leads));
		wait(&status);
	}
	unlink(path);
	while (status && (line = strsep(&rest, "\n")))
		printf("# %s\n", line);
	printf("%s [CONF-20] outbounds of %d random routes\n",
	       status ? "not ok" : "ok", round);
	return status != 0;
}
