/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Apps that see no network, see no_network.c. */
#ifndef NO_NETWORK_H
#define NO_NETWORK_H

#include "known.h"

/* Call when the BPF programs are attached, as they reject the traffic. */
void no_network_start(void);
/* Call when the lists, the installed packages or system_server may have
 * changed.
 */
void no_network_update(void);
/* Whether the system supports it, as found by the daemon. */
enum known no_network_supported(void);
/* Restore the network of all apps. Call when the daemon has exited. */
void no_network_reset(void);

#endif
