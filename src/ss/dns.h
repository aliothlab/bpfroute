/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Asks the resolver of /etc/resolv.conf, from a socket that says for whom. */
#ifndef DNS_H
#define DNS_H

#include <stddef.h>
#include <stdint.h>
#include <netinet/in.h>
#include "origin.h"

#define DNS_ADDRS 8
#define DNS_QUESTION_MAX (12 + 255 + 4 + 11)

struct lookup;
/* n is 0 if there is no address, or no answer. The lookup is over by then. */
typedef void (*dns_done)(void *of, const struct in6_addr *addrs, int n);

void dns_init(const char *resolv_conf);
/* NULL if it could not even be asked; done is not called then. */
struct lookup *dns_ask(const char *name, const struct origin *o, dns_done done,
		       void *of);
void dns_cancel(struct lookup *l);

/* For dns.c and its tests. type is 1 or 28. */
size_t dns_question(uint8_t *p, uint16_t id, const char *name, uint16_t type);
/* The addresses an answer to that question has, -1 if it is not one. */
int dns_answer(const uint8_t *p, size_t n, const uint8_t *q, size_t qlen,
	       struct in6_addr *addrs, int max);

#endif
