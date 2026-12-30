/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Common functions for TCP and UDP. All sockets are AF_INET6 and also handle
 * IPv4, except those listening on :: only.
 */
#ifndef NET_H
#define NET_H

#include <stdbool.h>
#include <stddef.h>
#include <netinet/in.h>
#include "conf.h"

/* Format an address as "192.0.2.1:443". Valid until the next call. */
const char *net_addr_str(const struct sockaddr_in6 *a);

/* Log the first use of the key of s from an address. what is "connection" or
 * "packet".
 */
void net_authenticated(const struct server *s, const struct sockaddr_in6 *peer,
		       const char *what);

void net_setsockopt(int fd, int level, int option, int value);
/* Create a non-blocking dual-stack socket, regardless of net.ipv6.bindv6only.
 */
int net_socket(int type);
/* pidfd of the parent process, or -1 */
extern int starter_pidfd;

/* Create a bound socket, and listen on it for SOCK_STREAM. If the address does
 * not exist yet, wait for it. Exits on other errors.
 */
int net_listen(const struct listening *place, int type, bool transparent,
	       const char *what, const char *name);
/* Whether an address must not be accessed through a server: local addresses
 * that are not public, multicast and broadcast.
 */
bool net_inside(const struct in6_addr *a);
/* Whether a connection was made directly to the client instead of being
 * redirected to it.
 */
bool net_itself(const struct client *c, const struct sockaddr_in6 *to);

struct expected;

void tcp_init(void);
/* Connect to the server for a connection that has not arrived yet. */
void tcp_expect(const struct client *c, const struct expected *e);
void udp_init(void);

/* Start the helper process, which keeps CAP_NET_RAW and CAP_NET_BIND_SERVICE.
 * It only creates UDP sockets bound to remote addresses and ports.
 */
void helper_start(void);
/* Returns -1 and sets errno on failure. */
int helper_socket(const struct sockaddr_in6 *at);

#endif
