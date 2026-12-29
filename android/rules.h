/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The rules in use as they are shown: one line each, and one for each app of a
 * list. The daemon has them in a table, any other process reads them there: see
 * rules.c.
 */
#ifndef RULES_H
#define RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <linux/types.h>

/* In the daemon, of conf. held: as prog_load(). */
void rules_put(bool held);

/* of the configuration in use, by struct in_use; false if none is */
struct in_use;
bool rules_in_use(struct in_use *in_use);

/* A line. app: it is of one, whose number is uid; UINT_MAX if it is not
 * installed. all: the number is without the user's, and means the app of each.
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
	/* of all that they say */
	__u32 gen;
};

/* From any process; what l had is given back. Empty if no configuration is in
 * use.
 */
void rules_read(struct rule_lines *l);
/* The place of the line that a flow of this app, or for that one, was decided
 * by; -1 if there is none.
 */
int rules_line(const struct rule_lines *l, int route, __u32 uid, __u32 for_uid);

void show_rules(void);

#endif
