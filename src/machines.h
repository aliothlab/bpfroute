/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MACHINES_H
#define MACHINES_H

struct ip;

/* Name of the container with this address, or NULL. */
const char *machine_of(const struct ip *ip);

#endif
