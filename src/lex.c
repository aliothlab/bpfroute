// SPDX-License-Identifier: GPL-2.0-or-later
/* Tokenizer of the configuration file, see lex.h. */
#define pr_fmt(...) "config: " __VA_ARGS__
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lex.h"
#include "platform.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/strscpy.h"

struct lex lex;
/* position and line number after the current token */
static const char *at;
static int next_line;

void lex_fail(const char *fmt, ...)
{
	char text[2 * WORD_MAX];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	die("%s:%d: %s", lex.path, lex.line, text);
}

void lex_at(const char *path, int line)
{
	lex.path = path;
	lex.line = line;
}

void lex_start(const char *path, const char *text)
{
	lex_at(path, 1);
	next_line = 1;
	at = text;
	lex_next();
}

static enum token read_sign(void)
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
			lex_fail("unexpected &, expected &&");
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
		break;
	default:
		break;
	}
	at--;
	return T_WORD;
}

void lex_next(void)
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
	lex.tok = read_sign();
	if (lex.tok != T_WORD)
		return;
	while (*at && !strchr(" \t\r\n{}(),=#&", *at) && strncmp(at, "->", 2) &&
	       strncmp(at, "||", 2)) {
		if (n == WORD_MAX - 1)
			lex_fail("word is longer than %d characters",
				 WORD_MAX - 1);
		lex.word[n++] = *at++;
	}
	lex.word[n] = '\0';
}

const char *lex_token(void)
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

bool lex_is(const char *s)
{
	return lex.tok == T_WORD && !strcmp(lex.word, s);
}

void lex_expect(enum token t, const char *what)
{
	if (lex.tok != t)
		lex_fail("expected %s", what);
	lex_next();
}

void lex_end_line(void)
{
	if (lex.tok != T_NEWLINE && lex.tok != T_END)
		lex_fail("expected end of line");
	while (lex.tok == T_NEWLINE)
		lex_next();
}

void lex_open_block(void)
{
	lex_expect(T_OPEN, "{");
	lex_end_line();
}

bool lex_closed(void)
{
	if (lex.tok == T_END)
		lex_fail("expected } before the end of the file");
	return lex.tok == T_CLOSE;
}

void lex_close_block(void)
{
	lex_next();
	lex_end_line();
}

bool lex_exists(const char *what, const char *name)
{
	const struct missing *m;

	for (m = missing; m->name; m++)
		if (!strcmp(m->what, what) && !strcmp(m->name, name))
			return false;
	return true;
}

static void __noreturn unknown_key(const char *what, const struct key *keys,
				   size_t n)
{
	char names[WORD_MAX] = "";
	size_t i, len = 0;

	for (i = 0; i < n && len < sizeof(names); i++)
		if (!keys[i].now && lex_exists(what, keys[i].name))
			len += snprintf(names + len, sizeof(names) - len,
					"%s%s", len ? ", " : "", keys[i].name);
	lex_fail("unknown key '%s' in %s, expected %s", lex_token(), what,
		 names);
}

unsigned int lex_read_keys(const char *what, const struct key *keys, size_t n,
			   void *to)
{
	unsigned int seen = 0;
	size_t i;

	while (!lex_closed()) {
		for (i = 0; i < n && !lex_is(keys[i].name); i++)
			;
		if (i == n || !lex_exists(what, keys[i].name))
			unknown_key(what, keys, n);
		if (keys[i].now)
			lex_fail("%s has been replaced by %s", keys[i].name,
				 keys[i].now);
		if (seen & 1u << i)
			lex_fail("duplicate %s", keys[i].name);
		seen |= 1u << i;
		keys[i].read((char *)to + keys[i].at);
	}
	return seen;
}

bool lex_has_key(unsigned int seen, const struct key *keys, const char *name)
{
	while (strcmp(keys->name, name)) {
		keys++;
		seen >>= 1;
	}
	return seen & 1;
}

void lex_one_value(void)
{
	char name[WORD_MAX];

	strscpy(name, lex.word, sizeof(name));
	lex_next();
	lex_expect(T_EQUALS, "=");
	if (lex.tok != T_WORD)
		lex_fail("missing value for %s", name);
}

__u32 lex_number_value(void)
{
	__u32 n;

	lex_one_value();
	if (!parse_number(lex.word, &n))
		lex_fail("%s: not a number", lex.word);
	lex_next();
	lex_end_line();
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

void *array_grow(void *array, size_t n, size_t size)
{
	if (n & (n - 1))
		return array;
	array = reallocarray(array, n ? n * 2 : 1, size);
	if (!array)
		lex_fail("out of memory");
	return array;
}

char *lex_strdup(const char *s)
{
	char *c = strdup(s);

	if (!c)
		lex_fail("out of memory");
	return c;
}
