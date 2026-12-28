/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The text of the configuration file: tokens, blocks of keys, and the line that
 * is at fault. What the keys mean is not known here.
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

/* Where it is read. A function that reads leaves the token after what it has
 * read at hand. lex.c alone writes to this.
 */
extern struct lex {
	const char *path;
	int line;
	enum token tok;
	char word[WORD_MAX]; /* of T_WORD */
	const char *from; /* where the token begins in the text */
} lex;

/* Ends the program, with the file and the line at hand before what is wrong. */
void __noreturn __printf(1, 2) lex_fail(const char *fmt, ...);

/* from the first line of this text on */
void lex_start(const char *path, const char *text);
/* where something is wrong, or another file is read by itself */
void lex_at(const char *path, int line);
void lex_next(void);
/* the token at hand, as the file has it */
const char *lex_token(void);
/* whether it is this word */
bool lex_is(const char *s);
void lex_expect(enum token t, const char *what);
void lex_end_line(void);

/* A block: lex_open_block(), then until lex_closed(), then lex_close_block(). */
void lex_open_block(void);
bool lex_closed(void);
void lex_close_block(void);

/* One key of a block. This is all that there is to say of a key: whatever is
 * read, refused as unknown or as there twice goes by the table that it is in.
 */
struct key {
	const char *name;
	/* Reads "= value", or the block of the key, to the end of its line. The
	 * token at hand is the name; to is what the block is about, at bytes on.
	 */
	void (*read)(void *to);
	size_t at;
	/* what it is called now, instead of all this */
	const char *now;
};

#define KEY(name, read, type, member) \
	{ name, read, offsetof(type, member), NULL }
/* one that is about more than one member */
#define KEY_TO_ALL(name, read) { name, read, 0, NULL }
#define OLD_KEY(name, now) { name, NULL, 0, now }

/* Whether this system has the word: see platform.h. */
bool lex_exists(const char *what, const char *name);

/* Reads the keys of an open block, and says which were there: a bit for each, by
 * its place in the table. what: the block, for the messages.
 */
unsigned int lex_read_keys(const char *what, const struct key *keys, size_t n,
			   void *to);
/* whether this one was */
bool lex_has_key(unsigned int seen, const struct key *keys, const char *name);

/* "= " after the name at hand; the word that follows is at hand then. */
void lex_one_value(void);
/* lex_one_value() and the rest of the line */
__u32 lex_number_value(void);

/* What a word says; false if it does not. */
bool parse_number(const char *s, __u32 *value);
bool parse_port(const char *s, __u16 *port);
bool parse_ip(const char *s, struct ip *ip);

/* the entry at n of an array that grows by one */
void *array_grow(void *array, size_t n, size_t size);
#define array_push(array, n)                                          \
	({                                                            \
		(array) = array_grow((array), (n), sizeof(*(array))); \
		&(array)[(n)++];                                      \
	})
char *lex_strdup(const char *s);

#endif
