/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Whose traffic a socket carries, for the program in the kernel. */
#ifndef ORIGIN_H
#define ORIGIN_H

#include <stdbool.h>
#include <netinet/in.h>
#include "../bpf/origin.h"

struct origin origin_of(const struct sockaddr_in6 *peer, const char *inbound);
/* False if the configuration wants it and the kernel did not take it. */
bool origin_declare(int fd, const struct origin *o);

#endif
