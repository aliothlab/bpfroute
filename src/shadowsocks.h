/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Shadowsocks server and client processes, see shadowsocks.c. */
#ifndef SHADOWSOCKS_H
#define SHADOWSOCKS_H

/* prepare their configuration, and drop the capabilities needed only for them
 */
void shadowsocks_init(void);
/* From now on they run. started: whenever one of them is, NULL if nobody needs to
 * know.
 */
void shadowsocks_run(void (*started)(void));

#endif
