// SPDX-License-Identifier: GPL-2.0-or-later
/* Hash table of fixed size, see tab.h. */
#include <stdlib.h>
#include <string.h>
#include "tab.h"
#include "vcalloc.h"

void *tab_key(const struct tab *t, unsigned int i)
{
	return t->keys + (size_t)i * t->ks;
}

void *tab_val(const struct tab *t, unsigned int i)
{
	return t->vals + (size_t)i * t->vs;
}

void tab_init(struct tab *t, unsigned int cap, size_t ks, size_t vs)
{
	t->nb = cap * 2;
	t->cap = cap;
	t->ks = ks;
	t->vs = vs;
	t->head = vcalloc(t->nb, sizeof(*t->head));
	t->next = vcalloc(cap, sizeof(*t->next));
	t->used = vcalloc(cap, 1);
	t->keys = vcalloc(cap, ks);
	t->vals = vcalloc(cap, vs ? vs : 1);
	if (!t->head || !t->next || !t->used || !t->keys || !t->vals)
		abort();
}

static unsigned int tab_hash(const struct tab *t, const void *k)
{
	unsigned int h = 2166136261u;
	const uint8_t *p = k;

	for (size_t i = 0; i < t->ks; i++)
		h = (h ^ p[i]) * 16777619u;
	return h % t->nb;
}

static int tab_find(const struct tab *t, const void *k)
{
	for (int i = t->head[tab_hash(t, k)]; i; i = t->next[i - 1]) {
		if (!memcmp(tab_key(t, (unsigned int)i - 1), k, t->ks))
			return i - 1;
	}
	return -1;
}

static void tab_unlink(struct tab *t, int i)
{
	int *p = &t->head[tab_hash(t, tab_key(t, (unsigned int)i))];

	while (*p && *p != i + 1)
		p = &t->next[*p - 1];
	if (*p)
		*p = t->next[i];
	t->used[i] = 0;
}

void *tab_get(const struct tab *t, const void *k)
{
	int i = tab_find(t, k);

	return i < 0 ? NULL : tab_val(t, (unsigned int)i);
}

void *tab_put(struct tab *t, const void *k)
{
	int i = tab_find(t, k);
	unsigned int h;

	if (i < 0) {
		for (h = 0; h < 64 && t->used[(t->clock + h) % t->cap]; h++)
			;
		i = (int)((t->clock + (h < 64 ? h : 0)) % t->cap);
		t->clock = ((unsigned int)i + 1) % t->cap;
		if (t->used[i])
			tab_unlink(t, i);
		h = tab_hash(t, k);
		memcpy(tab_key(t, (unsigned int)i), k, t->ks);
		t->next[i] = t->head[h];
		t->head[h] = i + 1;
		t->used[i] = 1;
	}
	memset(tab_val(t, (unsigned int)i), 0, t->vs);
	return tab_val(t, (unsigned int)i);
}

int tab_victim(const struct tab *t)
{
	unsigned int h;

	for (h = 0; h < 64; h++) {
		if (!t->used[(t->clock + h) % t->cap])
			return -1;
	}
	return (int)(t->clock % t->cap);
}

void tab_del(struct tab *t, const void *k)
{
	int i = tab_find(t, k);

	if (i >= 0)
		tab_unlink(t, i);
}
