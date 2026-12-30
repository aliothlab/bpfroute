/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Text of the rules for display: one line per rule, or one per app for rules
 * with a list. The daemon stores them in a map, which other processes read. See
 * rules.c.
 */
#ifndef RULES_H
#define RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <linux/types.h>

/* Store the rules of conf. Called in the daemon. held: see prog_load(). */
void rules_put(bool held);

/* read the current configuration, returns false if there is none */
struct in_use;
bool rules_in_use(struct in_use *in_use);

/* A line. For a line of an app, uid is its UID, or UINT_MAX if it is not
 * installed. all: uid is an app ID and stands for all users.
 */
struct rule_line {
	char *text;
	int kind;
	int route;
	bool app;
	bool all;
	__u32 uid;
};

struct rule_lines {
	struct rule_line *line;
	size_t n;
	/* hash of all lines */
	__u32 gen;
};

/* Read the rules from any process. The previous content of l is freed. The
 * result is empty if there is no configuration.
 */
void rules_read(struct rule_lines *l);
/* Index of the line that a flow matched, by rule, UID and the UID the sender
 * acted for. Returns -1 if there is none.
 */
int rules_line(const struct rule_lines *l, int route, __u32 uid, __u32 for_uid);

void show_rules(void);

#endif
