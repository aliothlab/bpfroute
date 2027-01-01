/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Shadowsocks server and client processes, see shadowsocks.c. */
#ifndef SHADOWSOCKS_H
#define SHADOWSOCKS_H

#include <linux/types.h>

/* prepare their configuration */
void shadowsocks_init(void);
/* Also pass a descriptor to the client, with this option. Call it before
 * shadowsocks_run().
 */
void shadowsocks_give(const char *option, int fd);
/* capabilities required to start them, see privileges.h */
__u32 shadowsocks_caps(void);
/* start the processes */
void shadowsocks_run(void);

#endif
