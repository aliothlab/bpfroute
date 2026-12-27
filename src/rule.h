/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The sets and the rules of the configuration file: see rule.c. */
#ifndef RULE_H
#define RULE_H

#include <stdbool.h>
#include "conf.h"

/* what the following is read into */
void rules_start(struct conf *c);
/* what is in the block set */
void read_sets(void);
/* what is in the block dns, or in route */
void read_rules(bool dns);
/* The sets come to the conditions that name them; each has to be named. */
void rules_finish(void);

#endif
