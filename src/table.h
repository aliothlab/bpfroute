/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TABLE_H
#define TABLE_H

#include "conf.h"

/* Lookup tables for addresses. IPv4 uses a page of classes for each /16 and an
 * LPM trie for longer prefixes; IPv6 uses an LPM trie. Each prefix includes the
 * conditions of all prefixes that contain it.
 */
struct table {
	__u16 lpm4_top[1 << 16];
	struct lpm4_page *lpm4_pages;
	size_t nlpm4_pages;
	__u64 class_bits[256];
	int nclasses;
	struct net_bits *lpm4;
	size_t nlpm4;
	struct net_bits *lpm6;
	size_t nlpm6;
};

void table_build(const struct net_bits *nets, size_t n, struct table *t);
__u64 table_lookup(const struct table *t, const struct ip *ip);

#endif
