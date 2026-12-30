/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Let connections to the built-in Shadowsocks client wait until it is connected
 * to its server.
 *
 * Otherwise the kernel would complete the handshake with the listening socket
 * immediately. While the server is unreachable, programs would believe that they
 * are connected.
 */
#ifndef HANDSHAKE_H
#define HANDSHAKE_H

/* Requires CAP_NET_RAW. Call it after loading the programs and before starting
 * the client.
 */
void handshake_init(void);

#endif
