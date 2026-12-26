// SPDX-License-Identifier: GPL-2.0-only
/* Which domain an address was last answered for, and to whom. The kernel's
 * tables hold that; the daemon is the only one that writes them, and keeps here
 * who each entry is of. When a table is full, it is the one with the most
 * entries that loses its oldest: whoever has asked for less than that keeps
 * everything, however much the others ask.
 */
#define pr_fmt(fmt) "dns: " fmt
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <bpf/bpf.h>
#include "daemon.h"
#include "publish.h"
#include "records.h"

/* How many entries a full table loses at once: whatever is added after that has
 * to wait for the programs that may still be reading them.
 */
#define ROOM 32

struct link {
	struct link *prev, *next;
};

/* one entry of the table in the kernel, in the order they were written */
struct place {
	struct link link;
	struct owner *owner;
	union {
		struct domain_key domain;
		struct program_key program;
	} key;
};

/* a program or, by its MAC, a LAN host */
struct owner {
	struct link link;
	struct link places;
	struct owner *chain;
	struct program who;
	__u32 n;
};

/* by_count: the owners of each number of entries. nplaces and nowners: how many
 * have ever been needed, the memory of the others is not touched.
 */
struct table {
	int fd;
	__u32 size, most, nplaces, nowners;
	struct place *places;
	struct owner *owners, **hash;
	struct link free_places, free_owners, *by_count;
};

static struct table process_table, program_table, lan_table;
static int forgets_fd;
static __u64 seed;
/* counts the records, for their order */
static __u64 last;

static void link_init(struct link *l)
{
	l->prev = l;
	l->next = l;
}

static void link_del(struct link *l)
{
	l->prev->next = l->next;
	l->next->prev = l->prev;
}

static void link_add(struct link *l, struct link *head)
{
	l->prev = head->prev;
	l->next = head;
	head->prev->next = l;
	head->prev = l;
}

static void link_move(struct link *l, struct link *head)
{
	link_del(l);
	link_add(l, head);
}

static __u32 times_forgotten(void)
{
	__u32 n = 0;

	if (bpf_map_lookup_elem(forgets_fd, &(__u32){ 0 }, &n))
		die("map forgets: %s", strerror(errno));
	return n;
}

static void table_init(struct table *t, int fd)
{
	struct bpf_map_info info = {};
	__u32 len = sizeof(info), i;

	if (bpf_map_get_info_by_fd(fd, &info, &len))
		die("map: %s", strerror(errno));
	*t = (struct table){ .fd = fd, .size = info.max_entries };
	t->places = calloc(t->size, sizeof(*t->places));
	t->owners = calloc(t->size, sizeof(*t->owners));
	t->hash = calloc(t->size, sizeof(*t->hash));
	t->by_count = calloc(t->size + 1, sizeof(*t->by_count));
	if (!t->places || !t->owners || !t->hash || !t->by_count)
		die("out of memory");
	link_init(&t->free_places);
	link_init(&t->free_owners);
	for (i = 0; i <= t->size; i++)
		link_init(&t->by_count[i]);
}

void records_init(const struct record_maps *maps)
{
	if (getrandom(&seed, sizeof(seed), 0) != sizeof(seed))
		die("getrandom: %s", strerror(errno));
	forgets_fd = maps->forgets;
	table_init(&process_table, maps->process);
	table_init(&program_table, maps->program);
	table_init(&lan_table, maps->lan);
}

static struct owner **find_owner(const struct table *t,
				 const struct program *who)
{
	const __u8 *p = (const __u8 *)who;
	struct owner **at;
	__u64 h = seed;
	size_t i;

	for (i = 0; i < sizeof(*who); i++) {
		h = (h ^ p[i]) * 0x9fb21c651e98df25;
		h ^= h >> 32;
	}
	at = &t->hash[h % t->size];
	while (*at && memcmp(&(*at)->who, who, sizeof(*who)))
		at = &(*at)->chain;
	return at;
}

/* Of those that have entries there are never more than entries. */
static struct owner *get_owner(struct table *t, const struct program *who)
{
	struct owner **at = find_owner(t, who), *o = *at;

	if (o)
		return o;
	if (t->free_owners.next == &t->free_owners)
		link_add(&t->owners[t->nowners++].link, &t->free_owners);
	o = container_of(t->free_owners.next, struct owner, link);
	link_del(&o->link);
	link_init(&o->places);
	link_init(&o->link);
	o->chain = NULL;
	o->who = *who;
	o->n = 0;
	*at = o;
	return o;
}

static void owner_count(struct table *t, struct owner *o, int by)
{
	struct owner **at;

	o->n += by;
	if (o->n > t->most)
		t->most = o->n;
	link_move(&o->link, o->n ? &t->by_count[o->n] : &t->free_owners);
	while (t->most && t->by_count[t->most].next == &t->by_count[t->most])
		t->most--;
	if (o->n)
		return;
	at = find_owner(t, &o->who);
	*at = o->chain;
}

static void take(struct table *t, struct place *p, const struct program *who)
{
	p->owner = get_owner(t, who);
	link_move(&p->link, &p->owner->places);
	owner_count(t, p->owner, 1);
}

static void give_back(struct table *t, struct place *p)
{
	link_move(&p->link, &t->free_places);
	owner_count(t, p->owner, -1);
}

static void lose_one(struct table *t)
{
	struct owner *o =
		container_of(t->by_count[t->most].next, struct owner, link);
	struct place *p = container_of(o->places.next, struct place, link);

	unpublish(t->fd, &p->key);
	give_back(t, p);
}

static struct place *get_place(struct table *t)
{
	int i;

	if (t->free_places.next == &t->free_places) {
		if (t->nplaces < t->size)
			link_add(&t->places[t->nplaces++].link,
				 &t->free_places);
		else
			for (i = 0; i < ROOM; i++)
				lose_one(t);
	}
	return container_of(t->free_places.next, struct place, link);
}

/* Returns whether the address stood for a domain with other conditions. */
static bool put(struct table *t, const void *key, size_t size,
		struct addr_domain *new)
{
	struct addr_domain was;
	struct place *p;
	bool known = published(t->fd, key, &was);

	if (known) {
		p = &t->places[was.known.place];
		give_back(t, p);
	} else {
		p = get_place(t);
		memset(&p->key, 0, sizeof(p->key));
		memcpy(&p->key, key, size);
	}
	take(t, p, &new->who);
	new->known.place = p - t->places;
	new->known.order = ++last;
	if (!publish(t->fd, key, new)) {
		pr_warn_ratelimited("an answer's address is not recorded: %s",
				    strerror(errno));
		if (!known)
			give_back(t, p);
		return false;
	}
	return known && was.known.forgotten == new->known.forgotten &&
	       was.known.bits != new->known.bits;
}

/* To who asked, the address stands for the name asked last. Whether it stood
 * for one with other conditions, to the process or to the program, is what is
 * returned.
 */
bool records_put(const struct ask *query, const struct ip *ip, __u64 bits,
		 const char *name)
{
	struct domain_key key = { .ip = *ip, .who = query->who };
	struct program_key program = { .ip = *ip, .program = query->program };
	struct addr_domain new = { .known = { .bits = bits,
					      .forgotten = times_forgotten() },
				   .who = query->program };
	bool other = false;

	strncpy(new.name, name, sizeof(new.name) - 1);
	if (query->ifindex) {
		new.who.cgroup = query->who;
		return put(&lan_table, &key, sizeof(key), &new);
	}
	if (query->who)
		other |= put(&process_table, &key, sizeof(key), &new);
	if (query->program.proc[0])
		other |= put(&program_table, &program, sizeof(program), &new);
	return other;
}

struct carried {
	__u8 key[sizeof(struct program_key)];
	struct addr_domain value;
};

static int by_age(const void *a, const void *b)
{
	__u64 x = ((const struct carried *)a)->value.known.order;
	__u64 y = ((const struct carried *)b)->value.known.order;

	return (x > y) - (x < y);
}

static void carry(struct table *t, int from, size_t size)
{
	__u32 forgotten = times_forgotten(), n = 0, i;
	struct carried *all = calloc(t->size, sizeof(*all));
	struct program_key key, next;
	bool more;

	if (!all)
		die("out of memory");
	more = !bpf_map_get_next_key(from, NULL, &key);
	while (more && n < t->size) {
		more = !bpf_map_get_next_key(from, &key, &next);
		if (published(from, &key, &all[n].value) &&
		    all[n].value.known.forgotten == forgotten)
			memcpy(all[n++].key, &key, size);
		key = next;
	}
	qsort(all, n, sizeof(*all), by_age);
	for (i = 0; i < n; i++) {
		all[i].value.known.bits =
			conf_domain_bits(&conf, all[i].value.name);
		put(t, all[i].key, size, &all[i].value);
	}
	free(all);
}

/* What was answered holds under this configuration as well, by the conditions
 * that name the domain now. The configuration before keeps its own tables, for
 * its programs. Nobody writes them any more: the daemon that did has gone.
 */
void records_carry(const struct record_maps *from)
{
	if (from->process >= 0)
		carry(&process_table, from->process, sizeof(struct domain_key));
	if (from->program >= 0)
		carry(&program_table, from->program,
		      sizeof(struct program_key));
	if (from->lan >= 0)
		carry(&lan_table, from->lan, sizeof(struct domain_key));
}
