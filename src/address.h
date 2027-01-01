/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Parsing and formatting of addresses, in the format used by the programs. */
#ifndef ADDRESS_H
#define ADDRESS_H

#include <stdbool.h>
#include <arpa/inet.h>
#include "bpf/abi.h"

/* IPv4 addresses are stored as IPv4-mapped IPv6 */
#define MAPPED htonl(0xffff)

bool is_v4(const struct ip *ip);
bool is_zero(const struct ip *ip);
bool is_link_local(const struct ip *ip);
/* AF_INET or AF_INET6 */
int ip_family(const struct ip *ip);

/* returns false if it is neither an IPv4 nor an IPv6 address */
bool ip_parse(const char *s, struct ip *ip);
const char *ip_text(char text[INET6_ADDRSTRLEN], const struct ip *ip);
/* address and port, with brackets for IPv6 */
#define ENDPOINT_TEXT (INET6_ADDRSTRLEN + 8)
const char *endpoint_text(char text[ENDPOINT_TEXT], const struct ip *ip,
			  __be16 port);
/* The result is valid until the next call. */
const char *ip_str(const struct ip *ip);
/* formats a device number, see bpf/abi.h */
const char *device_str(__u64 number);

#endif
