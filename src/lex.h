/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Tokenizer of the configuration file, and parsing of blocks with keys. The
 * meaning of the keys is defined by the callers.
 */
#ifndef LEX_H
#define LEX_H

#include <stdbool.h>
#include <stddef.h>
#include <linux/types.h>
#include "bpf/abi.h"
#include "lib/compiler.h"

#define WORD_MAX 256

enum token {
	T_WORD,
	T_OPEN,
	T_CLOSE,
	T_LPAREN,
	T_RPAREN,
	T_COMMA,
	T_EQUALS,
	T_ARROW,
	T_AND,
	T_OR,
	T_NEWLINE,
	T_END,
};

/* State of the tokenizer, only modified by lex.c. After a function has read
 * something, the next token is the current one.
 */
extern struct lex {
	const char *path;
	int line;
	enum token tok;
	char word[WORD_MAX]; /* for T_WORD */
	const char *from; /* start of the token in the text */
} lex;

/* Exit with an error message, prefixed with the file and line. */
void __noreturn __printf(1, 2) lex_fail(const char *fmt, ...);

/* start with the first line of text */
void lex_start(const char *path, const char *text);
/* set the position for error messages, also when reading other files */
void lex_at(const char *path, int line);
void lex_next(void);
/* text of the current token */
const char *lex_token(void);
/* whether the current token is this word */
bool lex_is(const char *s);
void lex_expect(enum token t, const char *what);
void lex_end_line(void);

/* Read a block: call lex_open_block(), loop until lex_closed(), then call
 * lex_close_block().
 */
void lex_open_block(void);
bool lex_closed(void);
void lex_close_block(void);

/* A key of a block. Unknown and duplicate keys are rejected based on the tables
 * of these.
 */
struct key {
	const char *name;
	/* Read "= value" or a nested block up to the end of the line. The
	 * current token is the name of the key. to points at bytes into the
	 * structure passed to lex_read_keys().
	 */
	void (*read)(void *to);
	size_t at;
	/* new name of a key that has been renamed */
	const char *now;
};

#define KEY(name, read, type, member) \
	{ name, read, offsetof(type, member), NULL }
/* a key that sets several members */
#define KEY_TO_ALL(name, read) { name, read, 0, NULL }
#define OLD_KEY(name, now) { name, NULL, 0, now }

/* Whether this platform supports the word, see platform.h. */
bool lex_exists(const char *what, const char *name);

/* Read all keys of an open block. Returns a bit mask of the keys that were
 * present, by index. what is the name of the block for error messages.
 */
unsigned int lex_read_keys(const char *what, const struct key *keys, size_t n,
			   void *to);
/* whether a key was present */
bool lex_has_key(unsigned int seen, const struct key *keys, const char *name);

/* Read "=" after the name of a key. The value becomes the current token. */
void lex_one_value(void);
/* the same, for a number and the end of the line */
__u32 lex_number_value(void);

/* These return false if the word is invalid. */
bool parse_number(const char *s, __u32 *value);
bool parse_port(const char *s, __u16 *port);
bool parse_ip(const char *s, struct ip *ip);

/* make room for an element at index n */
void *array_grow(void *array, size_t n, size_t size);
#define array_push(array, n)                                          \
	({                                                            \
		(array) = array_grow((array), (n), sizeof(*(array))); \
		&(array)[(n)++];                                      \
	})
char *lex_strdup(const char *s);

#endif
