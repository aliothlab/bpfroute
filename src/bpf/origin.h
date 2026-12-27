/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the servers and the clients say to the kernel of a socket, before it
 * connects or sends anything, by setsockopt(SOL_BPFROUTE), see socket.bpf.c.
 * BPFROUTE_ORIGIN: whose traffic it carries, a struct origin. From the user of
 * the servers only.
 * BPFROUTE_OUTBOUND: the outbound that it leaves through whatever the rules say,
 * its name in OUT_NAME bytes. From the user of the clients only, and only one of
 * type direct.
 */
#ifndef BPF_ORIGIN_H
#define BPF_ORIGIN_H

#include <linux/types.h>

#define SOL_BPFROUTE 0x62706672 /* "bpfr" */
#define BPFROUTE_ORIGIN 1
#define BPFROUTE_OUTBOUND 2
#define INBOUND_NAME 32
#define OUT_NAME 32

struct origin {
	__be32 addr[4]; /* where the device comes from, IPv4 mapped */
	__be16 port;
	__u8 mac[6]; /* zeros: it is not on a link of this host */
	char inbound[INBOUND_NAME]; /* filled up with zeros */
};

#endif
