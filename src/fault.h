/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Why connections of an outbound fail: see fault.c. */
#ifndef FAULT_H
#define FAULT_H

#include <stdbool.h>
#include <linux/types.h>

#define FAULT_TEXT 80

/* where fault_find() looks: the tables of these names */
void fault_maps(int outbounds, int proxy_socks, int exits);
/* What this host knows of why connections of this outbound to an address of that
 * family fail now, if they do. oifname: of the outbound.
 */
bool fault_find(char text[FAULT_TEXT], __u32 out, bool v4, const char *oifname);

#endif
