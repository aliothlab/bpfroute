/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the words of the configuration file say. Those that say whether end in
 * false, the others in fail().
 */
#ifndef VALUE_H
#define VALUE_H

#include <stdbool.h>
#include <linux/types.h>
#include "conf.h"

/* a prefix whose bits after its length are 0, or an address */
bool parse_net(const char *s, struct net *net);
/* an address, or an address and a port: 1.2.3.4:53, [2001:db8::1]:53 */
bool parse_endpoint(const char *s, struct endpoint *e);
/* in lower case, without the final dot; name has room for a word */
bool parse_domain(const char *s, char *name);

/* com.example.app, or com.example.app@10 for that user alone; the name is a copy */
bool parse_app(const char *s, struct app_bits *app);

/* by its name, or a number */
__u32 user_id(const char *s);
__u32 group_id(const char *s);

/* A name of the file: of one interface, or with a * at its end, and there only,
 * of all whose names begin so.
 */
void check_ifname(const char *s, bool wildcard);

#endif
