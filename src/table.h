/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef TABLE_H
#define TABLE_H

#include "conf.h"

/* What the kernel looks an address up in: for IPv4 a page of classes per /16
 * with the longer prefixes apart, for IPv6 prefixes. Each prefix carries the
 * conditions of every prefix it lies in.
 */
struct table {
	__u16 tops[1 << 16];
	struct page *pages;
	size_t npages;
	__u64 class_bits[256];
	int nclasses;
	struct net_bits *nets4;
	size_t nnets4;
	struct net_bits *nets6;
	size_t nnets6;
};

void table_build(const struct net_bits *nets, size_t n, struct table *t);
__u64 table_lookup(const struct table *t, const struct ip *ip);

#endif
