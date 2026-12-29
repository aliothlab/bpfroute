// SPDX-License-Identifier: GPL-2.0-or-later
/* The address sets as the tables that the programs look them up in. */
#define pr_fmt(...) "config: " __VA_ARGS__
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include "address.h"
#include "table.h"
#include "lib/log.h"

static void *alloc(size_t n, size_t size)
{
	void *p = calloc(n ? n : 1, size);

	if (!p)
		die("out of memory");
	return p;
}

static int by_length(const void *a, const void *b)
{
	const struct net_bits *x = a, *y = b;

	if (x->net.len != y->net.len)
		return x->net.len < y->net.len ? -1 : 1;
	return memcmp(&x->net.ip, &y->net.ip, sizeof(x->net.ip));
}

/* the address with only its first len bits, counted over all 128 */
static struct ip masked(const struct ip *ip, unsigned int len)
{
	struct ip m = *ip;
	unsigned int i;

	for (i = 0; i < 4; i++) {
		if (len >= (i + 1) * 32)
			continue;
		m.a[i] = len <= i * 32 ?
				 0 :
				 m.a[i] & htonl(~0u << ((i + 1) * 32 - len));
	}
	return m;
}

/* The longest of the n sorted prefixes that holds this one, NULL if none does.
 * present: which lengths there are.
 */
static const struct net_bits *find_outer(const struct net_bits *e, size_t n,
					 const struct net_bits *inner,
					 const bool *present)
{
	unsigned int shift = inner->net.v4 ? 96 : 0;
	const struct net_bits *outer;
	struct net_bits key = {};
	int len;

	for (len = inner->net.len - 1; len >= 0; len--) {
		if (!present[len])
			continue;
		key.net.len = len;
		key.net.ip = masked(&inner->net.ip, shift + len);
		outer = bsearch(&key, e, n, sizeof(*e), by_length);
		if (outer)
			return outer;
	}
	return NULL;
}

/* Sorts the prefixes, joins the equal ones, and gives each the conditions of
 * the prefixes around it.
 */
static size_t enclose(struct net_bits *e, size_t n)
{
	const struct net_bits *outer;
	bool present[129] = {};
	size_t i, m = 0;

	qsort(e, n, sizeof(*e), by_length);
	for (i = 0; i < n; i++) {
		if (m && !by_length(&e[m - 1], &e[i]))
			e[m - 1].bits |= e[i].bits;
		else
			e[m++] = e[i];
	}
	for (i = 0; i < m; i++) {
		outer = find_outer(e, i, &e[i], present);
		if (outer)
			e[i].bits |= outer->bits;
		present[e[i].net.len] = true;
	}
	return m;
}

static __u8 class_of(struct table *t, __u64 bits)
{
	int i;

	for (i = 0; i < t->nclasses; i++)
		if (t->class_bits[i] == bits)
			return i;
	if (i == CLASS_SPLIT)
		die("too many combinations of address sets");
	t->class_bits[t->nclasses++] = bits;
	return i;
}

static size_t new_page(struct table *t)
{
	if (t->nlpm4_pages == 1 << 16)
		die("too many pages of addresses");
	if (!(t->nlpm4_pages & (t->nlpm4_pages - 1))) {
		t->lpm4_pages =
			realloc(t->lpm4_pages,
				(t->nlpm4_pages ? t->nlpm4_pages * 2 : 1) *
					sizeof(*t->lpm4_pages));
		if (!t->lpm4_pages)
			die("out of memory");
	}
	return t->nlpm4_pages++;
}

/* The address of a net of IPv4 as a number. */
static __u32 host4(const struct net_bits *e)
{
	return ntohl(e->net.ip.a[3]);
}

/* What is known while the tables of IPv4 are built, by the first 16 bits of an
 * address: the sets of nets of up to 16 bits, and where there is a longer one the
 * sets by the next 8 bits.
 */
struct building {
	__u64 *top;
	__u64 **detail;
};

static void fill_top(struct building *b, const struct net_bits *nets, size_t n)
{
	__u32 i, count;
	size_t k;

	for (k = 0; k < n; k++) {
		if (!nets[k].net.v4 || nets[k].net.len > 16)
			continue;
		count = 1u << (16 - nets[k].net.len);
		for (i = 0; i < count; i++)
			b->top[(host4(&nets[k]) >> 16) + i] |= nets[k].bits;
	}
}

/* The nets of more than 24 bits are left to the table of prefixes. */
static void fill_detail(struct building *b, const struct net_bits *nets,
			size_t n, struct table *t)
{
	__u32 host, i, j, count;
	size_t k;

	for (k = 0; k < n; k++) {
		if (!nets[k].net.v4 || nets[k].net.len <= 16)
			continue;
		i = host4(&nets[k]) >> 16;
		if (b->detail[i])
			continue;
		b->detail[i] = alloc(256, sizeof(**b->detail));
		for (j = 0; j < 256; j++)
			b->detail[i][j] = b->top[i];
	}
	for (k = 0; k < n; k++) {
		if (!nets[k].net.v4 || nets[k].net.len <= 16)
			continue;
		if (nets[k].net.len > 24) {
			t->lpm4[t->nlpm4++] = nets[k];
			continue;
		}
		host = host4(&nets[k]);
		count = 1u << (24 - nets[k].net.len);
		for (j = 0; j < count; j++)
			b->detail[host >> 16][((host >> 8) & 0xff) + j] |=
				nets[k].bits;
	}
}

/* Each of the longest nets lies in one of 24 bits, which has the sets of all that
 * hold it.
 */
static void add_enclosing(const struct building *b, struct table *t)
{
	size_t k, count = t->nlpm4;
	struct net_bits *e;
	__u32 host;

	for (k = 0; k < count; k++) {
		host = host4(&t->lpm4[k]);
		e = &t->lpm4[t->nlpm4++];
		*e = t->lpm4[k];
		e->net.len = 24;
		e->net.ip.a[3] = htonl(host & ~0xffu);
		e->bits = b->detail[host >> 16][(host >> 8) & 0xff];
	}
	t->nlpm4 = enclose(t->lpm4, t->nlpm4);
}

/* One page for each class where nothing longer than 16 bits is. */
static void fill_pages(const struct building *b, struct table *t)
{
	int uniform[256];
	size_t page;
	__u32 i, j;

	memset(uniform, -1, sizeof(uniform));
	for (i = 0; i < 1 << 16; i++) {
		if (b->detail[i]) {
			page = new_page(t);
			for (j = 0; j < 256; j++)
				t->lpm4_pages[page].class[j] =
					class_of(t, b->detail[i][j]);
			t->lpm4_top[i] = page;
			continue;
		}
		j = class_of(t, b->top[i]);
		if (uniform[j] < 0) {
			uniform[j] = new_page(t);
			memset(&t->lpm4_pages[uniform[j]], j,
			       sizeof(*t->lpm4_pages));
		}
		t->lpm4_top[i] = uniform[j];
	}
}

static void build4(const struct net_bits *nets, size_t n, struct table *t)
{
	struct building b = {
		.top = alloc(1 << 16, sizeof(*b.top)),
		.detail = alloc(1 << 16, sizeof(*b.detail)),
	};
	__u32 host, i;
	size_t k;

	t->lpm4 = alloc(2 * n, sizeof(*t->lpm4));
	fill_top(&b, nets, n);
	fill_detail(&b, nets, n, t);
	add_enclosing(&b, t);
	class_of(t, 0);
	fill_pages(&b, t);
	for (k = 0; k < t->nlpm4; k++) {
		if (t->lpm4[k].net.len != 24)
			continue;
		host = host4(&t->lpm4[k]);
		t->lpm4_pages[t->lpm4_top[host >> 16]]
			.class[(host >> 8) & 0xff] = CLASS_SPLIT;
	}
	for (i = 0; i < 1 << 16; i++)
		free(b.detail[i]);
	free(b.detail);
	free(b.top);
}

void table_build(const struct net_bits *nets, size_t n, struct table *t)
{
	size_t k;

	memset(t, 0, sizeof(*t));
	build4(nets, n, t);
	t->lpm6 = alloc(n, sizeof(*t->lpm6));
	for (k = 0; k < n; k++)
		if (!nets[k].net.v4)
			t->lpm6[t->nlpm6++] = nets[k];
	t->nlpm6 = enclose(t->lpm6, t->nlpm6);
}

static __u64 longest_match(const struct net_bits *e, size_t n,
			   const struct ip *ip, unsigned int shift)
{
	struct net_bits key;
	const struct net_bits *hit;
	int len;

	for (len = 128 - shift; len >= 0; len--) {
		key.net.len = len;
		key.net.ip = masked(ip, shift + len);
		hit = bsearch(&key, e, n, sizeof(*e), by_length);
		if (hit)
			return hit->bits;
	}
	return 0;
}

/* as the kernel does it */
__u64 table_lookup(const struct table *t, const struct ip *ip)
{
	__u32 host = ntohl(ip->a[3]);
	__u8 class;

	if (ip->a[0] || ip->a[1] || ip->a[2] != MAPPED)
		return longest_match(t->lpm6, t->nlpm6, ip, 0);
	class = t->lpm4_pages[t->lpm4_top[host >> 16]].class[(host >> 8) & 0xff];
	if (class != CLASS_SPLIT)
		return t->class_bits[class];
	return longest_match(t->lpm4, t->nlpm4, ip, 96);
}
