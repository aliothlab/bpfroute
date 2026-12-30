/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Access of the client to the local network, see local.c. */
#ifndef LOCAL_H
#define LOCAL_H

#include <linux/types.h>

/* Allow this UID to connect to servers in the local network, until the system
 * restarts. Not needed before Android 16.
 */
void local_allow(__u32 uid);

#endif
