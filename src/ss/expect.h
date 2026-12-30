/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Connections announced by the daemon before they arrive. The client connects
 * to the server first and reports the result, so that the daemon can let the
 * connection through or reject it.
 */
#ifndef EXPECT_H
#define EXPECT_H

#include <stdbool.h>
#include <stdint.h>
#include <netinet/in.h>

/* Message in both directions. port: port of the client, identifies the server.
 * refused: only used in replies. There is no reply if the server does not
 * respond.
 */
struct expected {
	struct in6_addr from, to;
	in_port_t sport, dport;
	uint16_t port;
	bool refused;
	uint8_t pad;
};

/* fd: socket of type SOCK_SEQPACKET */
void expect_init(int fd);
void expect_reply(const struct expected *e);

#endif
