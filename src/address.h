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
const char *ip_text(char text[INET6_ADDRSTRLEN], const struct ip *ip);
/* an address and a port, with the brackets that IPv6 needs */
#define ENDPOINT_TEXT (INET6_ADDRSTRLEN + 8)
const char *endpoint_text(char text[ENDPOINT_TEXT], const struct ip *ip,
			  __be16 port);
/* Each is good until the next call. */
const char *ip_str(const struct ip *ip);
/* what the number of a device stands for, see bpf/abi.h */
const char *device_str(__u64 number);

#endif
