/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HANDSHAKE_H
#define HANDSHAKE_H

/* Let proxied connections of apps succeed only after the client has connected to
 * the server. Call it after loading the programs and before starting the client.
 */
void handshake_start(void);

#endif
