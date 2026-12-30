/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Parsing of values in the configuration file. Functions returning bool return
 * false on error, all others exit.
 */
#ifndef VALUE_H
#define VALUE_H

#include <stdbool.h>
#include <linux/types.h>
#include "conf.h"

/* a prefix without host bits, or an address */
bool parse_net(const char *s, struct net *net);
/* an address with optional port, such as 1.2.3.4:53 or [2001:db8::1]:53 */
bool parse_endpoint(const char *s, struct endpoint *e);
/* converts to lower case without trailing dot; name must hold a whole word */
bool parse_domain(const char *s, char *name);

/* Parse com.example.app, or com.example.app@10 for a single user. The name is
 * copied.
 */
bool parse_app(const char *s, struct app_bits *app);

/* name or number */
__u32 user_id(const char *s);
__u32 group_id(const char *s);

/* Check an interface name. If wildcard is true, it may end with * to match a
 * prefix.
 */
void check_ifname(const char *s, bool wildcard);

#endif
