/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What only Android itself can say of the network it is in: see names.c. */
#ifndef NAMES_H
#define NAMES_H

/* From now on the file HOSTS_PATH says where the servers are that the resolvers of
 * the network are to be asked for.
 */
void names_start(void);
/* It may be another network. */
void names_ask(void);

#endif
