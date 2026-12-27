// SPDX-License-Identifier: GPL-2.0-or-later
/* table-check SEED: random prefixes, the table built from them, and every
 * lookup compared with trying each prefix in turn.
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../src/address.h"
#include "../../src/table.h"

static bool within(const struct net *net, const struct ip *ip)
{
	unsigned int i, len = net->len + (net->v4 ? 96 : 0);
	bool v4 = !ip->a[0] && !ip->a[1] && ip->a[2] == htonl(0xffff);

	if (v4 != net->v4)
		return false;
	for (i = 0; i < len; i++)
		if ((ntohl(ip->a[i / 32]) ^ ntohl(net->ip.a[i / 32])) &
		    1u << (31 - i % 32))
			return false;
	return true;
}

static struct ip random_ip(bool v4)
{
	struct ip ip;
	int i;

	for (i = 0; i < 4; i++)
		ip.a[i] = htonl((__u32)random() << 16 ^ random());
	if (v4) {
		ip.a[0] = 0;
		ip.a[1] = 0;
		ip.a[2] = htonl(0xffff);
		if (random() % 2)
			ip.a[3] = htonl(0x0a000000 | (random() & 0x3ffff));
	} else if (random() % 2) {
		ip.a[0] = htonl(0x20010db8);
		ip.a[1] = htonl(random() & 0xff);
	}
	return ip;
}

int main(int argc, char **argv)
{
	static struct table t;
	size_t n = 2000, i, k, wrong = 0;
	struct net_bits *nets;
	struct ip ip;
	__u64 want;

	srandom(argc > 1 ? atoi(argv[1]) : 1);
	nets = calloc(n, sizeof(*nets));
	for (i = 0; i < n; i++) {
		struct net *net = &nets[i].net;
		unsigned int len, j;

		net->v4 = random() % 3;
		net->ip = random_ip(net->v4);
		len = net->v4 ? 4 + random() % 29 : 16 + random() % 113;
		if (random() % 20 == 0)
			len = random() % 4;
		net->len = len;
		for (j = len + (net->v4 ? 96 : 0); j < 128; j++)
			net->ip.a[j / 32] &= ~htonl(1u << (31 - j % 32));
		nets[i].bits = 1ull << (random() % 40);
	}
	table_build(nets, n, &t);
	for (k = 0; k < 20000; k++) {
		if (k % 4 == 0) {
			i = random() % n;
			ip = nets[i].net.ip;
			if (random() % 2)
				ip.a[3] ^= htonl(random() & 0x1ff);
			if (nets[i].net.v4) {
				ip.a[0] = 0;
				ip.a[1] = 0;
				ip.a[2] = htonl(0xffff);
			}
		} else {
			ip = random_ip(k % 2);
		}
		want = 0;
		for (i = 0; i < n; i++)
			if (within(&nets[i].net, &ip))
				want |= nets[i].bits;
		wrong += want != table_lookup(&t, &ip);
	}
	free(nets);
	printf("%s [TABLE-01] pages %zu classes %d longer %zu v6 %zu wrong %zu\n",
	       wrong ? "not ok" : "ok", t.nlpm4_pages, t.nclasses, t.nlpm4,
	       t.nlpm6, wrong);
	return wrong != 0;
}
