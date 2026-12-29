// SPDX-License-Identifier: GPL-2.0-or-later
/* Which conditions a domain meets: see domain.h. */
#define pr_fmt(...) "config: " __VA_ARGS__
#include <stdlib.h>
#include <string.h>
#include "domain.h"
#include "lex.h"
#include "lib/strscpy.h"

/* every so many of the names stand whole, for a search by halves */
#define DOMAIN_STEP 16

static __u8 domain_class(struct conf *c, __u64 bits)
{
	int i;

	for (i = 0; i < c->ndomain_classes; i++)
		if (c->domain_class[i] == bits)
			return i;
	if (i == 256)
		lex_fail("too many combinations of domain sets");
	c->domain_class[c->ndomain_classes++] = bits;
	return i;
}

static void turn_round(char *s)
{
	size_t i, n = strlen(s);
	char c;

	for (i = 0; i < n / 2; i++) {
		c = s[i];
		s[i] = s[n - 1 - i];
		s[n - 1 - i] = c;
	}
}

static int by_name(const void *a, const void *b)
{
	const struct domain_name *x = a, *y = b;

	return strcmp(x->name, y->name);
}

static size_t in_common(const char *a, const char *b)
{
	size_t n = 0;

	while (a[n] && a[n] == b[n])
		n++;
	return n;
}

/* names: sorted, turned round; the same one may be there more than once */
static void pack(struct conf *c, const struct domain_name *names, size_t count,
			 size_t bytes)
{
	const char *before = "";
	size_t len = 0, same, i, n;
	__u64 bits;

	if (bytes > 0xffffffff)
		lex_fail("too many domains");
	c->domains = malloc(bytes + 1);
	c->domain_index = calloc(count / DOMAIN_STEP + 1, sizeof(__u32));
	if (!c->domains || !c->domain_index)
		lex_fail("out of memory");
	for (i = 0; i < count; i++) {
		bits = names[i].bits;
		while (i + 1 < count &&
		       !strcmp(names[i].name, names[i + 1].name))
			bits |= names[++i].bits;
		same = in_common(names[i].name, before);
		if (c->ndomains % DOMAIN_STEP == 0) {
			c->domain_index[c->ndomains / DOMAIN_STEP] = len;
			same = 0;
		}
		c->domains[len++] = domain_class(c, bits);
		c->domains[len++] = same;
		n = strlen(names[i].name + same) + 1;
		memcpy(c->domains + len, names[i].name + same, n);
		len += n;
		before = names[i].name;
		c->ndomains++;
	}
	c->domains = realloc(c->domains, len + 1);
	if (!c->domains)
		lex_fail("out of memory");
}

void domain_pack(struct conf *c, struct domain_name *names, size_t count)
{
	size_t bytes = 0, i;

	for (i = 0; i < count; i++) {
		turn_round(names[i].name);
		bytes += strlen(names[i].name) + 3;
	}
	qsort(names, count, sizeof(*names), by_name);
	pack(c, names, count, bytes);
}

/* the conditions that name this domain itself, which is turned round */
static __u64 bits_of_domain(const struct conf *c, const char *name)
{
	size_t low = 0, high = (c->ndomains - 1) / DOMAIN_STEP + 1, mid, i,
	       same;
	const char *entry;
	char whole[WORD_MAX];
	int order;

	while (high - low > 1) {
		mid = (low + high) / 2;
		if (strcmp(c->domains + c->domain_index[mid] + 2, name) > 0)
			high = mid;
		else
			low = mid;
	}
	entry = c->domains + c->domain_index[low];
	for (i = low * DOMAIN_STEP;
	     i < c->ndomains && i < (low + 1) * DOMAIN_STEP; i++) {
		same = (__u8)entry[1];
		strscpy(whole + same, entry + 2, sizeof(whole) - same);
		order = strcmp(whole, name);
		if (!order)
			return c->domain_class[(__u8)entry[0]];
		if (order > 0)
			break;
		entry += strlen(entry + 2) + 3;
	}
	return 0;
}

__u64 domain_bits(const struct conf *c, const char *name)
{
	__u64 bits = 0, met;
	char turned[WORD_MAX];
	size_t i;

	if (!c->ndomains || strlen(name) >= sizeof(turned))
		return 0;
	strscpy(turned, name, sizeof(turned));
	turn_round(turned);
	for (i = strlen(turned); i; i--) {
		if (turned[i] && turned[i] != '.')
			continue;
		turned[i] = '\0';
		bits |= bits_of_domain(c, turned);
	}
	for (i = 0, met = bits; i < (size_t)c->njoined; i++) {
		if ((met & c->joined[i].need) == c->joined[i].need)
			bits |= c->joined[i].bit;
	}
	return bits;
}
