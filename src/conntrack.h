/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Connection tracking entries of the kernel.
 *
 * The NAT rules are only evaluated for the first packet of a connection, and
 * the result applies as long as the entry exists, see nf_nat_inet_fn() in
 * net/netfilter/nf_nat_core.c. When a flow changes its path, its entry must be
 * deleted: a masqueraded source would also be used towards a local proxy, and a
 * flow that was proxied would leave with the private address of the device.
 */
#ifndef CONNTRACK_H
#define CONNTRACK_H

#include "bpf/abi.h"

/* Delete the entry that has these addresses in either direction, if any. The
 * next packet creates a new one.
 */
void conntrack_forget(const struct flow_key *key);

#endif
