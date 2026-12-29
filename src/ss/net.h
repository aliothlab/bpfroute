/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What TCP and UDP have in common. All sockets are AF_INET6 and take IPv4 too,
 * except the one that listens on ::.
 */
#ifndef NET_H
#define NET_H

#include <stdbool.h>
#include <stddef.h>
#include <netinet/in.h>
#include "conf.h"

/* "192.0.2.1:443", in a buffer that the next call overwrites. */
const char *net_addr_str(const struct sockaddr_in6 *a);

/* Somebody has used the key of s: what, "connection" or "packet", came from
 * peer. Says so if the address is new.
 */
void net_authenticated(const struct server *s, const struct sockaddr_in6 *peer,
		       const char *what);

void net_setsockopt(int fd, int level, int option, int value);
/* For both families, whatever net.ipv6.bindv6only is; does not block. */
int net_socket(int type);
/* A pidfd of the process that started this one, or -1. */
extern int starter_pidfd;

/* Bound, and listening if it is a stream. Waits for an address that is not there
 * yet, as before the network is up. Ends the program if it cannot be.
 */
int net_listen(const struct listening *place, int type, bool transparent,
	       const char *what, const char *name);
/* An address that nobody is let to through a server: it is this machine's own
 * inside, or not that of one machine.
 */
bool net_inside(const struct in6_addr *a);
/* A client was asked for itself: nobody had redirected that. */
bool net_itself(const struct client *c, const struct sockaddr_in6 *to);

void tcp_init(void);
void udp_init(void);
/* The server of a client has another address. */
void udp_moved(const struct client *c);

/* The part that keeps its capabilities: it hands out UDP sockets that are bound
 * to an address of someone else, CAP_NET_RAW, and may be to a port below 1024,
 * CAP_NET_BIND_SERVICE. It does nothing else.
 */
void helper_start(void);
/* -1 and errno if there is none. */
int helper_socket(const struct sockaddr_in6 *at);

#endif
