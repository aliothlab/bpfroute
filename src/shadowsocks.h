/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The two processes beside this one that speak shadowsocks: see shadowsocks.c. */
#ifndef SHADOWSOCKS_H
#define SHADOWSOCKS_H

/* what they are given; and the capabilities that only they need are gone */
void shadowsocks_init(void);
/* From now on they run. started: whenever one of them is, NULL if nobody needs to
 * know.
 */
void shadowsocks_run(void (*started)(void));

#endif
