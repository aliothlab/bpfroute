// SPDX-License-Identifier: GPL-2.0-only
/* Which domains an address was answered for, and to whom. Every name is kept
 * with who asked for it, in tables that outlive the configuration and the
 * daemon. What the programs look up is worked out from them: the conditions of
 * the name asked for last, and those of the rules with must that any of the
 * names meets.
 *
 * The daemon is the only one that writes any of it, a name before what follows
 * from it. So whenever it is killed, the next one finds all that anybody was
 * told, and works out the same.
 *
 * When there is no room, it is the one with the most entries that loses its
 * oldest: whoever has asked for less than that keeps everything, however much
 * the others ask. This host and its LAN hosts are each sure of half, since a LAN
 * host can be any number of them.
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

/* what every object begins with; link is that of the free ones or its own */
struct object {
	struct link link;
	struct object *chain;
	__u64 hash;
};

/* used: how many have ever been needed, the memory of the others is not touched */
struct pool {
	char *objects;
	size_t object_size;
	__u32 size, used;
	struct link free;
	struct object **buckets;
};

/* a program or, by its MAC, a LAN host; link: of those with as many entries */
struct owner {
	struct object object;
	struct link entries;
	struct side *side;
	struct program who;
	__u32 n;
};

/* What the programs look up as one: an address and who asked. names: all that
 * it was answered for, by age. must: those of them that stay.
 */
struct domain {
	struct object object;
	struct link names, must;
	__u64 must_bits;
	struct known_domain known;
	struct domain_key key;
};

/* a name, at the same place as in domain_names; link: of its owner, by age */
struct entry {
	struct object object;
	struct link in_names, in_must;
	struct owner *owner;
	struct domain *domain;
	__u64 bits;
	__u32 next;
};

/* this host or the LAN: n entries, by_count: the owners of each number of them */
struct side {
	__u32 n, most;
	struct link *by_count;
};

static struct pool entries, domains, owners;
static struct side host, lan;
static int domains_fd, names_fd;
static int flushes_fd;
static __u32 flushed;
static __u64 seed;
/* counts the records, for their order */
static __u64 last;

static void link_init(struct link *l)
{
	l->prev = l;
	l->next = l;
}

static bool link_empty(const struct link *head)
{
	return head->next == head;
}

static void link_del(struct link *l)
{
	l->prev->next = l->next;
	l->next->prev = l->prev;
	link_init(l);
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

static __u64 hash_of(const void *data, size_t size, __u64 h)
{
	const __u8 *p = data;
	size_t i;

	for (i = 0; i < size; i++) {
		h = (h ^ p[i]) * 0x9fb21c651e98df25;
		h ^= h >> 32;
	}
	return h;
}

static void pool_init(struct pool *p, __u32 size, size_t object_size)
{
	*p = (struct pool){ .size = size, .object_size = object_size };
	p->objects = calloc(size, object_size);
	p->buckets = calloc(size, sizeof(*p->buckets));
	if (!p->objects || !p->buckets)
		die("out of memory");
	link_init(&p->free);
}

static void *pool_at(const struct pool *p, __u32 i)
{
	return p->objects + i * p->object_size;
}

static bool pool_full(const struct pool *p)
{
	return link_empty(&p->free) && p->used == p->size;
}

static void *pool_get(struct pool *p)
{
	struct object *o;

	if (link_empty(&p->free)) {
		o = pool_at(p, p->used++);
		link_init(&o->link);
		return o;
	}
	o = container_of(p->free.next, struct object, link);
	link_del(&o->link);
	return o;
}

static void pool_add(struct pool *p, struct object *o, __u64 hash)
{
	struct object **bucket = &p->buckets[hash % p->size];

	o->hash = hash;
	o->chain = *bucket;
	*bucket = o;
}

static void pool_del(struct pool *p, struct object *o)
{
	struct object **at = &p->buckets[o->hash % p->size];

	while (*at != o)
		at = &(*at)->chain;
	*at = o->chain;
	link_move(&o->link, &p->free);
}

#define for_each_match(o, p, h)                                \
	for ((o) = (void *)(p)->buckets[(h) % (p)->size]; (o); \
	     (o) = (void *)(o)->object.chain)                  \
		if ((o)->object.hash == (h))

static __u32 place_of(const struct entry *e)
{
	return e - (const struct entry *)entries.objects;
}

static void count_owner(struct owner *o, int by)
{
	struct side *side = o->side;

	o->n += by;
	side->n += by;
	if (o->n > side->most)
		side->most = o->n;
	if (o->n)
		link_move(&o->object.link, &side->by_count[o->n]);
	else
		pool_del(&owners, &o->object);
	while (side->most && link_empty(&side->by_count[side->most]))
		side->most--;
}

/* The entry is the latest of this owner from now on. There are never more owners
 * than entries.
 */
static void own(struct entry *e, const struct asked_name *a)
{
	struct side *side = a->kind == ASKED_BY_LAN ? &lan : &host;
	struct program who = a->program;
	struct owner *o;
	__u64 hash;

	if (side == &lan)
		who.cgroup = a->who;
	hash = hash_of(&who, sizeof(who), seed);
	for_each_match(o, &owners, hash)
		if (o->side == side && !memcmp(&o->who, &who, sizeof(who)))
			break;
	if (o && o == e->owner) {
		link_move(&e->object.link, &o->entries);
		return;
	}
	link_del(&e->object.link);
	if (e->owner)
		count_owner(e->owner, -1);
	if (!o) {
		o = pool_get(&owners);
		link_init(&o->entries);
		o->side = side;
		o->who = who;
		o->n = 0;
		pool_add(&owners, &o->object, hash);
	}
	link_add(&e->object.link, &o->entries);
	e->owner = o;
	count_owner(o, 1);
}

static struct domain_key key_of(const struct asked_name *a)
{
	struct domain_key key = { .ip = a->ip, .kind = a->kind };

	if (a->kind == ASKED_BY_PROGRAM)
		key.who = a->program;
	else
		key.who.cgroup = a->who;
	return key;
}

static struct domain *find_domain(const struct domain_key *key, __u64 hash)
{
	struct domain *d;

	for_each_match(d, &domains, hash)
		if (!memcmp(&d->key, key, sizeof(*key)))
			return d;
	return NULL;
}

static struct entry *find_entry(const struct domain *d, const char *name,
				__u64 hash)
{
	struct asked_name a;
	struct entry *e;
	__u32 at;

	for_each_match(e, &entries, hash) {
		at = place_of(e);
		if (e->domain == d && published(names_fd, &at, &a) &&
		    !strcmp(a.name, name))
			return e;
	}
	return NULL;
}

/* where the first with must is after this link, as known_domain has it */
static __u32 must_after(const struct link *l, const struct domain *d)
{
	if (l->next == &d->must)
		return 0;
	return place_of(container_of(l->next, struct entry, in_must)) + 1;
}

static bool set_next(struct entry *e, __u32 next)
{
	__u32 at = place_of(e);
	struct asked_name a;

	if (e->next == next)
		return true;
	if (!published(names_fd, &at, &a))
		return false;
	e->next = a.next = next;
	return publish(names_fd, &at, &a);
}

/* The programs are told what follows from the names there are. */
static bool tell(struct domain *d)
{
	const struct entry *latest =
		container_of(d->names.prev, struct entry, in_names);
	struct known_domain known = { .bits = latest->bits | d->must_bits,
				      .flushed = flushed,
				      .last = place_of(latest),
				      .must = must_after(&d->must, d) };

	if (!publish(domains_fd, &d->key, &known))
		return false;
	d->known = known;
	return true;
}

/* The entry is of this name from now on; the programs are not told yet. */
static struct domain *enter(struct entry *e, const struct asked_name *a,
			    __u64 bits)
{
	struct domain_key key = key_of(a);
	__u64 hash = hash_of(&key, sizeof(key), seed);
	struct domain *d = find_domain(&key, hash);

	if (!d) {
		d = pool_get(&domains);
		link_init(&d->names);
		link_init(&d->must);
		d->must_bits = 0;
		d->known = (struct known_domain){};
		d->key = key;
		pool_add(&domains, &d->object, hash);
	}
	pool_add(&entries, &e->object, hash_of(a->name, strlen(a->name), hash));
	link_init(&e->in_names);
	link_init(&e->in_must);
	link_add(&e->in_names, &d->names);
	e->owner = NULL;
	e->domain = d;
	e->bits = bits;
	e->next = a->next;
	if (bits & conf.must) {
		link_add(&e->in_must, d->must.next);
		d->must_bits |= bits & conf.must;
	}
	own(e, a);
	return d;
}

static void leave_must(struct entry *e)
{
	struct link *before = e->in_must.prev, *l;
	struct domain *d = e->domain;
	__u64 bits = 0;

	link_del(&e->in_must);
	if (before != &d->must)
		set_next(container_of(before, struct entry, in_must),
			 must_after(before, d));
	for (l = d->must.next; l != &d->must && bits != d->must_bits;
	     l = l->next)
		bits |= container_of(l, struct entry, in_must)->bits &
			conf.must;
	d->must_bits = bits;
}

static void drop(struct entry *e)
{
	static const struct asked_name nothing;
	__u32 at = place_of(e);
	struct domain *d = e->domain;

	if (!link_empty(&e->in_must))
		leave_must(e);
	link_del(&e->in_names);
	if (link_empty(&d->names)) {
		unpublish(domains_fd, &d->key);
		pool_del(&domains, &d->object);
	} else {
		tell(d);
	}
	publish(names_fd, &at, &nothing);
	pool_del(&entries, &e->object);
	count_owner(e->owner, -1);
}

static void lose_one(struct side *side)
{
	struct owner *o = container_of(side->by_count[side->most].next,
				       struct owner, object.link);

	drop(container_of(o->entries.next, struct entry, object.link));
}

static void make_room(struct side *asking)
{
	struct side *other = asking == &lan ? &host : &lan;
	int i;

	for (i = 0; i < ROOM; i++)
		lose_one(other->n > entries.size / 2 ? other : asking);
}

/* Returns whether to who asked the address stood for other conditions. */
static bool put(struct asked_name *a, __u64 bits)
{
	struct domain_key key = key_of(a);
	__u64 hash = hash_of(&key, sizeof(key), seed);
	struct domain *d = find_domain(&key, hash);
	bool other = d && d->known.bits != bits, known;
	struct entry *e = NULL;
	__u32 at;

	if (d)
		e = find_entry(d, a->name,
			       hash_of(a->name, strlen(a->name), hash));
	known = e;
	if (!known) {
		if (pool_full(&entries))
			make_room(a->kind == ASKED_BY_LAN ? &lan : &host);
		d = find_domain(&key, hash);
		e = pool_get(&entries);
	}
	a->order = ++last;
	a->next = known			? e->next :
		  d && bits & conf.must ? must_after(&d->must, d) :
					  0;
	at = place_of(e);
	if (!publish(names_fd, &at, a)) {
		pr_warn_ratelimited("failed to record address: %s",
				    strerror(errno));
		if (!known)
			link_add(&e->object.link, &entries.free);
		return false;
	}
	if (known) {
		link_move(&e->in_names, &d->names);
		own(e, a);
	} else {
		d = enter(e, a, bits);
	}
	if (!tell(d)) {
		pr_warn_ratelimited("failed to record address: %s",
				    strerror(errno));
		drop(e);
		return false;
	}
	return other;
}

static __u32 times_flushed(void)
{
	__u32 n = 0;

	if (bpf_map_lookup_elem(flushes_fd, &(__u32){ 0 }, &n))
		die("map flushes: %s", strerror(errno));
	return n;
}

/* To who asked, the address stands for the name asked last, besides those with
 * must. Whether it stood for other conditions, to the process or to the program,
 * is what is returned.
 */
bool records_put(const struct dns_query_src *query, const struct ip *ip,
		 const char *name)
{
	__u64 bits = conf_domain_bits(&conf, name);
	struct asked_name a = { .ip = *ip,
				.who = query->noted.source,
				.program = query->program };
	bool other = false;

	if (times_flushed() != flushed) {
		while (host.n)
			lose_one(&host);
		while (lan.n)
			lose_one(&lan);
		flushed = times_flushed();
	}
	a.flushed = flushed;
	strncpy(a.name, name, sizeof(a.name) - 1);
	if (query->ifindex) {
		a.program = (struct program){};
		a.kind = ASKED_BY_LAN;
		return put(&a, bits);
	}
	a.kind = ASKED_BY_PROCESS;
	if (query->noted.source)
		other |= put(&a, bits);
	a.kind = ASKED_BY_PROGRAM;
	if (query->program.proc[0])
		other |= put(&a, bits);
	return other;
}

struct aged {
	__u64 order;
	__u32 place;
};

static int by_age(const void *a, const void *b)
{
	const struct aged *x = a, *y = b;

	return (x->order > y->order) - (x->order < y->order);
}

static void side_init(struct side *side, __u32 size)
{
	__u32 i;

	*side = (struct side){ .by_count =
				       calloc(size + 1, sizeof(struct link)) };
	if (!side->by_count)
		die("out of memory");
	for (i = 0; i <= size; i++)
		link_init(&side->by_count[i]);
}

/* Which places are in use, by the age of what stands there. */
static struct aged *find_used(__u32 *n)
{
	static const struct asked_name nothing;
	struct aged *all = calloc(entries.size, sizeof(*all));
	struct asked_name a;
	struct entry *e;
	__u32 i;

	if (!all)
		die("out of memory");
	for (i = 0, *n = 0; i < entries.size; i++) {
		if (!published(names_fd, &i, &a))
			die("map domain_names: %s", strerror(errno));
		if (!a.order)
			continue;
		if (a.flushed != flushed) {
			publish(names_fd, &i, &nothing);
			continue;
		}
		for (; entries.used < i; entries.used++) {
			e = pool_at(&entries, entries.used);
			link_add(&e->object.link, &entries.free);
		}
		entries.used++;
		all[(*n)++] = (struct aged){ a.order, i };
	}
	qsort(all, *n, sizeof(*all), by_age);
	return all;
}

/* What was answered holds under this configuration as well, by the conditions
 * that name the domains now. The configuration before keeps what its programs
 * look up. Nobody writes the names any more: the daemon that did has gone.
 */
void records_init(int domain_map, int names, int flushes)
{
	struct bpf_map_info info = {};
	__u32 len = sizeof(info), n, i, next;
	struct asked_name a;
	struct aged *all;
	struct entry *e;

	if (getrandom(&seed, sizeof(seed), 0) != sizeof(seed))
		die("getrandom: %s", strerror(errno));
	domains_fd = domain_map;
	names_fd = names;
	flushes_fd = flushes;
	flushed = times_flushed();
	if (bpf_map_get_info_by_fd(names, &info, &len))
		die("map domain_names: %s", strerror(errno));
	pool_init(&entries, info.max_entries, sizeof(struct entry));
	pool_init(&domains, info.max_entries, sizeof(struct domain));
	pool_init(&owners, info.max_entries, sizeof(struct owner));
	side_init(&host, info.max_entries);
	side_init(&lan, info.max_entries);

	all = find_used(&n);
	for (i = 0; i < n; i++) {
		e = pool_at(&entries, all[i].place);
		link_init(&e->object.link);
		if (!published(names_fd, &all[i].place, &a))
			die("map domain_names: %s", strerror(errno));
		enter(e, &a, conf_domain_bits(&conf, a.name));
		next = e->bits & conf.must ?
			       must_after(&e->in_must, e->domain) :
			       0;
		if (!set_next(e, next))
			die("map domain_names: %s", strerror(errno));
		last = a.order;
	}
	for (i = 0; i < n; i++) {
		e = pool_at(&entries, all[i].place);
		if (e->in_names.next == &e->domain->names && !tell(e->domain))
			die("map domains: %s", strerror(errno));
	}
	free(all);
}

bool record_name(int names, const struct domain_key *key, __u32 place,
		 struct asked_name *a)
{
	struct domain_key found;

	if (!published(names, &place, a) || !a->order)
		return false;
	found = key_of(a);
	return !memcmp(&found, key, sizeof(found));
}
