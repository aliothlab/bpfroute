/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Shadowsocks server and client processes, see shadowsocks.c. */
#ifndef SHADOWSOCKS_H
#define SHADOWSOCKS_H

/* prepare their configuration, and drop the capabilities needed only for them
 */
void shadowsocks_init(void);
/* Also pass a descriptor to the client, with this option. Call it before
 * shadowsocks_run().
 */
void shadowsocks_give(const char *option, int fd);
/* Start the processes. started is called whenever one of them has started, and
 * may be NULL.
 */
void shadowsocks_run(void (*started)(void));

#endif
