/* SPDX-License-Identifier: GPL-2.0-or-later */
/* IP packets with any source address, sent through raw sockets. */
#ifndef RAWIP_H
#define RAWIP_H

#include <stdbool.h>
#include <stddef.h>
#include <linux/types.h>
#include <sys/uio.h>
#include "bpf/abi.h"

/* Add data to the sum of a checksum, and reduce the sum to 16 bits. All but the
 * last part must have an even length.
 */
__u32 rawip_sum(const void *data, size_t len, __u32 sum);
__u16 rawip_fold(__u32 sum);

/* These protocols do not receive anything. Returns -1 if IPv6 is disabled in
 * the kernel.
 */
int rawip_socket(int family, int protocol);

/* one socket for each address family */
struct rawip {
	int v4, v6;
};

void rawip_open(struct rawip *r);
/* Send a packet that consists of several parts, starting with the IP header.
 * ifindex: the interface to send it through, or 0. Sets errno on error, to
 * EMSGSIZE if the packet is larger than the MTU.
 */
bool rawip_send(const struct rawip *r, const struct iovec *parts, int n,
		__u32 ifindex, __u32 mark);

/* Send a datagram that is not fragmented. */
bool rawip_send_datagram(const struct rawip *r, const struct endpoint *from,
			 const struct endpoint *to, const struct iovec *data,
			 __u32 ifindex);

#endif
