// SPDX-License-Identifier: GPL-2.0-or-later
/* The text of the configuration file: see lex.h. */
#define pr_fmt(...) "config: " __VA_ARGS__
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lex.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/strscpy.h"

struct lex lex;
/* what follows the token at hand, and its line */
static const char *at;
static int next_line;

void fail(const char *fmt, ...)
{
	char text[2 * WORD_MAX];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	die("%s:%d: %s", lex.path, lex.line, text);
}

void lex_start(const char *path, const char *text)
{
	lex.path = path;
	lex.line = 1;
	next_line = 1;
	at = text;
	next();
}

static enum token sign(void)
{
	switch (*at++) {
	case '\n':
		next_line++;
		return T_NEWLINE;
	case '{':
		return T_OPEN;
	case '}':
		return T_CLOSE;
	case '(':
		return T_LPAREN;
	case ')':
		return T_RPAREN;
	case ',':
		return T_COMMA;
	case '=':
		return T_EQUALS;
	case '&':
		if (*at++ != '&')
			fail("unexpected &, conditions are joined with &&");
		return T_AND;
	case '|':
		if (*at == '|') {
			at++;
			return T_OR;
		}
		break;
	case '-':
		if (*at == '>') {
			at++;
			return T_ARROW;
		}
	}
	at--;
	return T_WORD;
}

void next(void)
{
	size_t n = 0;

	lex.line = next_line;
	at += strspn(at, " \t\r");
	if (*at == '#')
		at += strcspn(at, "\n");
	lex.from = at;
	if (!*at) {
		lex.tok = T_END;
		return;
	}
	lex.tok = sign();
	if (lex.tok != T_WORD)
		return;
	while (*at && !strchr(" \t\r\n{}(),=#&", *at) && strncmp(at, "->", 2) &&
	       strncmp(at, "||", 2)) {
		if (n == WORD_MAX - 1)
			fail("word is longer than %d characters", WORD_MAX - 1);
		lex.word[n++] = *at++;
	}
	lex.word[n] = '\0';
}

const char *token(void)
{
	static const char *const signs[] = {
		[T_END] = "end of file", [T_NEWLINE] = "end of line",
		[T_OPEN] = "{",		 [T_CLOSE] = "}",
		[T_LPAREN] = "(",	 [T_RPAREN] = ")",
		[T_COMMA] = ",",	 [T_EQUALS] = "=",
		[T_AND] = "&&",		 [T_OR] = "||",
		[T_ARROW] = "->",
	};

	return lex.tok == T_WORD ? lex.word : signs[lex.tok];
}

bool is(const char *s)
{
	return lex.tok == T_WORD && !strcmp(lex.word, s);
}

void expect(enum token t, const char *what)
{
	if (lex.tok != t)
		fail("expected %s", what);
	next();
}

void end_line(void)
{
	if (lex.tok != T_NEWLINE && lex.tok != T_END)
		fail("expected end of line");
	while (lex.tok == T_NEWLINE)
		next();
}

void open_block(void)
{
	expect(T_OPEN, "{");
	end_line();
}

bool closed(void)
{
	if (lex.tok == T_END)
		fail("expected } before the end of the file");
	return lex.tok == T_CLOSE;
}

void close_block(void)
{
	next();
	end_line();
}

static void __noreturn unknown_key(const char *what, const struct key *keys,
				   size_t n)
{
	char names[WORD_MAX] = "";
	size_t i, len = 0;

	for (i = 0; i < n && len < sizeof(names); i++)
		if (!keys[i].now)
			len += snprintf(names + len, sizeof(names) - len,
					"%s%s", len ? ", " : "", keys[i].name);
	fail("unknown key '%s' in %s, expected %s", token(), what, names);
}

unsigned int read_keys(const char *what, const struct key *keys, size_t n,
		       void *to)
{
	unsigned int seen = 0;
	size_t i;

	while (!closed()) {
		for (i = 0; i < n && !is(keys[i].name); i++)
			;
		if (i == n)
			unknown_key(what, keys, n);
		if (keys[i].now)
			fail("%s is now %s", keys[i].name, keys[i].now);
		if (seen & 1u << i)
			fail("duplicate %s", keys[i].name);
		seen |= 1u << i;
		keys[i].read((char *)to + keys[i].at);
	}
	return seen;
}

bool has_key(unsigned int seen, const struct key *keys, const char *name)
{
	while (strcmp(keys->name, name)) {
		keys++;
		seen >>= 1;
	}
	return seen & 1;
}

void one_value(void)
{
	char name[WORD_MAX];

	strscpy(name, lex.word, sizeof(name));
	next();
	expect(T_EQUALS, "=");
	if (lex.tok != T_WORD)
		fail("missing value for %s", name);
}

__u32 number_value(void)
{
	__u32 n;

	one_value();
	if (!parse_number(lex.word, &n))
		fail("%s: not a number", lex.word);
	next();
	end_line();
	return n;
}

bool parse_number(const char *s, __u32 *value)
{
	unsigned long long n;
	bool hex = s[0] == '0' && (s[1] == 'x' || s[1] == 'X');
	char *end;

	if (hex ? !s[2] : (*s < '0' || *s > '9' || (*s == '0' && s[1])))
		return false;
	errno = 0;
	n = strtoull(s, &end, hex ? 16 : 10);
	if (*end || errno || n > 0xffffffff)
		return false;
	*value = n;
	return true;
}

bool parse_port(const char *s, __u16 *port)
{
	__u32 n;

	if (!parse_number(s, &n) || !n || n > 65535)
		return false;
	*port = n;
	return true;
}

void *grow(void *array, size_t n, size_t size)
{
	if (n & (n - 1))
		return array;
	array = reallocarray(array, n ? n * 2 : 1, size);
	if (!array)
		fail("out of memory");
	return array;
}

char *copy(const char *s)
{
	char *c = strdup(s);

	if (!c)
		fail("out of memory");
	return c;
}
