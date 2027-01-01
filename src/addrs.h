/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Addresses of this host in the map local_addrs, see addrs.c. */
#ifndef ADDRS_H
#define ADDRS_H

#include <stdbool.h>
#include "netstate.h"

/* Returns false if an address could not be added. */
bool addrs_publish(const struct netstate *now);

#endif
