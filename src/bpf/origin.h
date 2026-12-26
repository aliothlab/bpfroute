/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What a server says to the kernel of a socket, before it connects or sends
 * anything: whose traffic that socket carries. setsockopt(SOL_BPFROUTE,
 * BPFROUTE_ORIGIN) takes it, see socket.bpf.c, from the user of the servers only.
 */
#ifndef BPF_ORIGIN_H
#define BPF_ORIGIN_H

#include <linux/types.h>

#define SOL_BPFROUTE 0x62706672 /* "bpfr" */
#define BPFROUTE_ORIGIN 1
#define INBOUND_NAME 32

struct origin {
	__be32 addr[4]; /* where the device comes from, IPv4 mapped */
	__be16 port;
	__u8 mac[6]; /* zeros: it is not on a link of this host */
	char inbound[INBOUND_NAME]; /* filled up with zeros */
};

#endif
