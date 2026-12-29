/* SPDX-License-Identifier: GPL-2.0-or-later */
/* DNS lookups. Servers use /etc/resolv.conf, with sockets attributed to the
 * client device. Clients use the given resolvers to resolve the names of their
 * servers.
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

/* first: the last resolver that responded, tried first. outbound: outbound used
 * for the queries, or empty.
 */
struct resolvers {
	struct sockaddr_in6 at[RESOLVERS_MAX];
	int n, first;
	char outbound[OUT_NAME];
};

/* Reasons for a failed lookup. */
enum dns_error {
#define DNS_ERROR(name, ...) DNS_ERROR_##name,
#include "dns_error_list.h"
};

const char *dns_error_str(enum dns_error err);

/* Result of a lookup. got: whether there was a response for IPv6 and IPv4,
 * including empty ones but not server failures. why: reason if n is 0. ttl:
 * lowest TTL in seconds.
 */
struct found {
	struct in6_addr addrs[DNS_ADDRS];
	int n;
	bool got[2];
	uint32_t ttl;
	enum dns_error why;
};

struct lookup;
/* Called after the lookup has been freed. */
typedef void (*dns_done)(void *of, const struct found *found);

void dns_init(const char *path);
/* Start a lookup. Either o or given is NULL. Returns NULL if no query could be
 * sent; done is not called in that case.
 */
struct lookup *dns_ask(const char *name, const struct origin *o,
		       struct resolvers *given, dns_done done, void *of);
void dns_cancel(struct lookup *l);

/* Used by dns.c and its tests. type is 1 or 28. */
size_t dns_question(uint8_t *p, uint16_t id, const char *name, uint16_t type);
/* Output buffer for the addresses. ttl is set to the lowest TTL if there are
 * any.
 */
struct dns_addrs {
	struct in6_addr *to;
	int max;
	uint32_t ttl;
};

/* Parse a response to the given question. Returns the number of addresses, or
 * -1 if it is not a valid response.
 */
int dns_answer(const uint8_t *p, size_t n, const uint8_t *q, size_t qlen,
	       struct dns_addrs *addrs);

#endif
