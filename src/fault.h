/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Reasons why connections of an outbound fail, see fault.c. */
#ifndef FAULT_H
#define FAULT_H

#include <stdbool.h>
#include <linux/types.h>

#define FAULT_TEXT 80

/* set the maps used by fault_find() */
void fault_maps(int outbounds, int proxy_socks, int exits);
/* Get the reason why connections of this outbound to an address of this family
 * currently fail. Returns false if none is known. oifname is the interface of
 * the outbound.
 */
bool fault_find(char text[FAULT_TEXT], __u32 out, bool v4, const char *oifname);

#endif
