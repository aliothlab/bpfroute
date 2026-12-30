/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Parsing of the sets and rules in the configuration file, see rule.c. */
#ifndef RULE_H
#define RULE_H

#include <stdbool.h>
#include "conf.h"

/* set the configuration to read into */
void rules_start(struct conf *c);
/* contents of the set block */
void read_sets(void);
/* contents of the dns or route block */
void read_rules(bool dns);
/* Assign the sets to the conditions that use them. Exits if a set is unused. */
void rules_finish(void);

#endif
