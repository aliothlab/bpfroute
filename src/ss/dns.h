/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Asks for the addresses of a name: the resolvers of /etc/resolv.conf, from a
 * socket that says for whom, or others that are given, for this program itself.
 */
#ifndef DNS_H
#define DNS_H

#include <stddef.h>
#include <stdint.h>
#include <netinet/in.h>
#include "bpf/origin.h"

#define DNS_ADDRS 8
#define RESOLVERS_MAX 4
#define DNS_QUESTION_MAX (12 + 255 + 4 + 11)

/* first: the one that is asked first, as it answered the last time. outbound: what
 * they are asked through, or empty.
 */
struct resolvers {
	struct sockaddr_in6 at[RESOLVERS_MAX];
	int n, first;
	char outbound[OUT_NAME];
};

/* Why there is no address. */
enum dns_error {
#define DNS_ERROR(name, ...) DNS_ERROR_##name,
#include "dns_error_list.h"
};

const char *dns_error_str(enum dns_error err);

/* What came of it. got: there was an answer about IPv6, about IPv4. That there is
 * no address is one, that the resolver has failed is not. why: if n is 0. ttl: in
 * seconds, of the address that is good for the shortest time.
 */
struct found {
	struct in6_addr addrs[DNS_ADDRS];
	int n;
	bool got[2];
	uint32_t ttl;
	enum dns_error why;
};

struct lookup;
/* The lookup is over by then. */
typedef void (*dns_done)(void *of, const struct found *found);

void dns_init(const char *path);
/* o or given is NULL. NULL if nobody could even be asked; done is not called
 * then.
 */
struct lookup *dns_ask(const char *name, const struct origin *o,
		       struct resolvers *given, dns_done done, void *of);
void dns_cancel(struct lookup *l);

/* For dns.c and its tests. type is 1 or 28. */
size_t dns_question(uint8_t *p, uint16_t id, const char *name, uint16_t type);
/* Where to write the addresses, and how many. ttl is written: the shortest of the
 * records, if there are addresses.
 */
struct dns_addrs {
	struct in6_addr *to;
	int max;
	uint32_t ttl;
};

/* How many addresses an answer to that question has, -1 if it is not one. */
int dns_answer(const uint8_t *p, size_t n, const uint8_t *q, size_t qlen,
	       struct dns_addrs *addrs);

#endif
