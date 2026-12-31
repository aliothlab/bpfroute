/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Connections and DNS lookups of apps that the system blocks, see blocked.c. */
#ifndef BLOCKED_H
#define BLOCKED_H

#include <stdbool.h>

/* Whether to record them. Has no effect if it has not changed. */
void blocked_record(bool on);

#endif
