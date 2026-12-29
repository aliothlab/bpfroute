/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The relay for DNS queries: see dns.c. */
#ifndef DNS_H
#define DNS_H

#include <stdbool.h>
#include "bpf/abi.h"

#define DNS_NOTE_IPS 6

/* an answer that the relay gave, for the monitor */
struct dns_note {
	struct ip client;
	struct dns_query_src query;
	__u16 qtype;
	__u8 out;
	__u8 rcode;
	__u8 nips;
	__u8 cached;
	__u8 pad[2];
	struct ip ips[DNS_NOTE_IPS];
	char name[DNS_NAME];
};

/* Listens, on the port that it had before if that is not 0; returns the port. The
 * others are the descriptors of the tables of these names.
 */
__u16 dns_start(__u16 before, int sock_info, int dns_query_src, int flushes);
/* The programs are attached, that keep others from using this. */
void dns_share_port(void);
/* what a child of the relay gives back before it reads anything */
void dns_in_child(void (*release)(void));
/* where the monitor hears of each answer; a negative number is nowhere */
void dns_notes(int fd);

#endif
