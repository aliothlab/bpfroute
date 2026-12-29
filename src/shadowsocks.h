/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Shadowsocks server and client processes, see shadowsocks.c. */
#ifndef SHADOWSOCKS_H
#define SHADOWSOCKS_H

/* prepare their configuration, and drop the capabilities needed only for them
 */
void shadowsocks_init(void);
/* start the processes */
void shadowsocks_run(void);

#endif
