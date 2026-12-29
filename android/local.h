/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The client and the local network: see local.c. */
#ifndef LOCAL_H
#define LOCAL_H

#include <linux/types.h>

/* Android's programs let this user reach servers in the local network, until
 * the phone starts again or the system does. Before Android 16 there is no such
 * thing.
 */
void local_allow(__u32 uid);

#endif
