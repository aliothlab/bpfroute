/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Disconnect the clients of the built-in Shadowsocks server at shutdown. */
#ifndef DISCONNECT_H
#define DISCONNECT_H

/* Close the TCP sockets of the server, listening ones first. Returns after a
 * RST has been sent on all connections. The server keeps running, but accepts
 * no more connections until it is restarted.
 */
void disconnect_clients(void);

#endif
