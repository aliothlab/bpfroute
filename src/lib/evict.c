// SPDX-License-Identifier: GPL-2.0-or-later
#include <stdlib.h>
#include "evict.h"

static int by_age(const struct claim *x, const struct claim *y)
{
	return (x->age > y->age) - (x->age < y->age);
}

static int by_source(const void *a, const void *b)
{
	const struct claim *x = a, *y = b;

	if (x->source != y->source)
		return x->source > y->source ? 1 : -1;
	return by_age(x, y);
}

static int by_newer(const void *a, const void *b)
{
	const struct claim *x = a, *y = b;

	if (x->newer != y->newer)
		return x->newer > y->newer ? 1 : -1;
	return by_age(x, y);
}

void evict_order(struct claim *claims, size_t n)
{
	size_t i;

	qsort(claims, n, sizeof(*claims), by_source);
	for (i = 0; i < n; i++)
		claims[i].newer = i && claims[i].source ==
							  claims[i - 1].source ?
					  claims[i - 1].newer + 1 :
					  0;
	qsort(claims, n, sizeof(*claims), by_newer);
}
