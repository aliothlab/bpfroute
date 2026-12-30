/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Socket options set by the Shadowsocks servers and clients before they connect
 * or send, using setsockopt(SOL_BPFROUTE). See socket.bpf.c.
 *
 * BPFROUTE_ORIGIN: the device whose traffic the socket carries, a struct
 * origin. Only accepted from the user of the servers.
 * BPFROUTE_OUTBOUND: the outbound to use regardless of the rules, a name of
 * OUT_NAME bytes. Only accepted from the user of the clients, and only for
 * outbounds of type direct.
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
	__be32 addr[4]; /* remote address of the device, IPv4-mapped */
	__be16 port;
	__u8 mac[6]; /* zero if not on a local link */
	char inbound[INBOUND_NAME]; /* padded with zeros */
};

#endif
