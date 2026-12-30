/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Socket options read by the BPF programs, see src/bpf/origin.h. */
#ifndef ORIGIN_H
#define ORIGIN_H

#include <stdbool.h>
#include <netinet/in.h>
#include "../bpf/origin.h"

struct origin origin_of(const struct sockaddr_in6 *peer, const char *inbound);
/* Set the device whose traffic the socket carries. Returns false if this is
 * enabled but was rejected by the kernel.
 */
bool origin_declare(int fd, const struct origin *o);
/* Set the outbound of the socket, a name of OUT_NAME bytes. Returns false if it
 * was rejected by the kernel.
 */
bool outbound_declare(int fd, const char name[OUT_NAME]);

#endif
