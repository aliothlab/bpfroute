/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What only Android itself can say of the network it is in: see names.c. */
#ifndef NAMES_H
#define NAMES_H

#include <stdbool.h>

/* From now on the file HOSTS_PATH says where the servers are that have a name.
 */
void names_start(void);
/* What the program that asks says when it finds none: a word, then the name.
 * False if this is not such a word.
 */
#define REASON_MAX 32
bool names_reason(const char *said, char reason[REASON_MAX]);
/* It may be another network. */
void names_ask(void);

#endif
