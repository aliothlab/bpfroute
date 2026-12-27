/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Addresses, as the programs and the daemon keep them, and how they are written.
 */
#ifndef ADDRESS_H
#define ADDRESS_H

#include <stdbool.h>
#include <arpa/inet.h>
#include "bpf/abi.h"

/* an IPv4 address is kept as an IPv4-mapped IPv6 one */
#define MAPPED htonl(0xffff)

bool is_v4(const struct ip *ip);
bool is_zero(const struct ip *ip);

/* false if it is none, of either family */
bool ip_parse(const char *s, struct ip *ip);
/* Each is good until the next call. */
const char *ip_str(const struct ip *ip);
/* what the number of a device stands for, see bpf/abi.h */
const char *device_str(__u64 number);

#endif
