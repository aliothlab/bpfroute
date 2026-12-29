// SPDX-License-Identifier: GPL-2.0-or-later
/* Which domains an address was answered for, and to whom. Every name is kept
 * with who asked for it, in tables that outlive the configuration and the
 * daemon. What the programs look up is worked out from them: the conditions of
 * the name asked for last, and those of the rules with must that any of the
 * names meets.
 *
 * The daemon is the only one that writes any of it, a record before what follows
 * from it and after the strings that it names; what goes, goes the other way
 * round. So whenever it is killed, the next one finds all that anybody was told,
 * and works out the same.
 *
 * When there is no room, it is the one with the most records that loses its
 * oldest: whoever has asked for less than that keeps everything, however much
 * the others ask. This host and its LAN hosts are each sure of half, since a LAN
 * host can be any number of them.
 */
#define pr_fmt(...) "dns: " __VA_ARGS__
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <bpf/bpf.h>
#include "conf.h"
#include "domain.h"
#include "entry.h"
#include "publish.h"
#include "records.h"
#include "vcalloc.h"
#include "lib/container_of.h"
#include "lib/log.h"
#include "lib/strscpy.h"

struct link {
	struct link *prev, *next;
};

/* what every object begins with; chain: the next in its bucket or free one */
struct object {
	struct object *chain;
	__u64 hash;
};

/* used: how many have ever been needed, the memory of the others is not touched */
struct pool {
	char *objects;
	size_t object_size;
	__u32 used;
	struct object *free;
	struct object **buckets;
};

/* A string in the kernel, a name or a struct program, and how many records have
 * it. It stands in two pools: by what it says and by its number.
 */
struct text {
	struct object by_text, by_number;
	__u64 number;
	__u32 refs;
	__u32 size;
	bool program;
	char s[];
};

/* a program or a LAN host, id as in record; link: of those with as many entries */
struct owner {
	struct object object;
	struct link link, entries;
	struct side *side;
	__u64 id;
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

/* a record, at the same place as in the kernel; link: of its owner, by age */
struct entry {
	struct object object;
	struct link link, in_names, in_must;
	struct owner *owner;
	struct domain *domain;
	struct text *name, *program;
	__u64 order;
	__u64 bits;
	__u32 next;
};

/* this host or the LAN: n entries, by_count: the owners of each number of them */
struct side {
	__u32 n, most;
	struct link *by_count;
};

static struct pool entries, domains, owners, texts, numbers;
static struct side host, lan;
static struct record_maps maps;
static __u32 flushed;
static __u64 seed;
/* counts the records, for their order */
static __u64 last;
/* the last number that was given, of a block that no other daemon gives */
static __u64 number;

static void link_init(struct link *l)
{
	l->prev = l;
	l->next = l;
}

/* a head of all zeros is that of an empty list */
static bool link_empty(const struct link *head)
{
	return !head->next || head->next == head;
}

static void link_del(struct link *l)
{
	l->prev->next = l->next;
	l->next->prev = l->prev;
	link_init(l);
}

static void link_add(struct link *l, struct link *head)
{
	if (!head->next)
		link_init(head);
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
		h = (h ^ p[i]) * 0x9fb21c651e98df25ull;
		h ^= h >> 32;
	}
	return h;
}

/* object_size: 0 if the objects are not of the pool's own memory */
static void pool_init(struct pool *p, size_t object_size)
{
	*p = (struct pool){ .object_size = object_size };
	p->objects = object_size ? vcalloc(DOMAINS_MAX, object_size) : NULL;
	p->buckets = vcalloc(DOMAINS_MAX, sizeof(*p->buckets));
	if ((object_size && !p->objects) || !p->buckets)
		die("out of memory");
}

static void *pool_at(const struct pool *p, __u32 i)
{
	return p->objects + i * p->object_size;
}

static bool pool_full(const struct pool *p)
{
	return !p->free && p->used == DOMAINS_MAX;
}

static void pool_free(struct pool *p, struct object *o)
{
	o->chain = p->free;
	p->free = o;
}

static void *pool_get(struct pool *p)
{
	struct object *o = p->free;

	if (!o)
		return pool_at(p, p->used++);
	p->free = o->chain;
	return o;
}

static void pool_add(struct pool *p, struct object *o, __u64 hash)
{
	struct object **bucket = &p->buckets[hash % DOMAINS_MAX];

	o->hash = hash;
	o->chain = *bucket;
	*bucket = o;
}

static void pool_del(struct pool *p, struct object *o)
{
	struct object **at = &p->buckets[o->hash % DOMAINS_MAX];

	while (*at != o)
		at = &(*at)->chain;
	*at = o->chain;
}

static struct object *with_hash(struct object *o, __u64 hash)
{
	while (o && o->hash != hash)
		o = o->chain;
	return o;
}

static struct object *first_match(const struct pool *p, __u64 hash)
{
	return with_hash(p->buckets[hash % DOMAINS_MAX], hash);
}

static struct object *next_match(const struct object *o)
{
	return with_hash(o->chain, o->hash);
}

/* like hlist_entry_safe() in the kernel */
#define entry_safe(ptr, type, member)                             \
	({                                                        \
		struct object *__ptr = (ptr);                     \
		__ptr ? container_of(__ptr, type, member) : NULL; \
	})

#define for_each_match(o, p, member, h)                                  \
	for (o = entry_safe(first_match(p, h), typeof(*(o)), member); o; \
	     o = entry_safe(next_match(&(o)->member), typeof(*(o)), member))

/* A daemon that is killed has not said how far it came, so each begins a block
 * of numbers of its own.
 */
static void take_numbers(void)
{
	__u32 zero = 0;
	__u64 end;

	if (bpf_map_lookup_elem(maps.numbered, &zero, &number))
		die("map numbered: %s", strerror(errno));
	end = number + (1ull << 32);
	if (bpf_map_update_elem(maps.numbered, &zero, &end, BPF_ANY))
		die("map numbered: %s", strerror(errno));
}

static __u64 next_number(void)
{
	number++;
	if (!(__u32)number) {
		take_numbers();
		number++;
	}
	return number;
}

static __u64 hash_number(__u64 n)
{
	return hash_of(&n, sizeof(n), seed);
}

static __u64 hash_text(const void *s, __u32 size, bool program)
{
	return hash_of(s, size, seed + program);
}

static struct text *text_new(__u64 n, const void *s, __u32 size, bool program)
{
	struct text *t = calloc(1, sizeof(*t) + size);

	if (!t)
		die("out of memory");
	t->number = n;
	t->refs = 1;
	t->size = size;
	t->program = program;
	memcpy(t->s, s, size);
	pool_add(&texts, &t->by_text, hash_text(s, size, program));
	pool_add(&numbers, &t->by_number, hash_number(n));
	return t;
}

static void text_put(struct text *t)
{
	__u32 i;
	__u64 key;

	if (!t || --t->refs)
		return;
	if (t->program)
		unpublish(maps.programs, t->s);
	for (i = 0; i < STRING_PARTS(t->size); i++) {
		key = string_key(t->number, i);
		unpublish(maps.strings, &key);
	}
	pool_del(&texts, &t->by_text);
	pool_del(&numbers, &t->by_number);
	free(t);
}

static bool text_publish(const struct text *t)
{
	struct string_part part;
	__u32 i, n;
	__u64 key;

	for (i = 0; i < STRING_PARTS(t->size); i++) {
		n = t->size - i * STRING_PART;
		key = string_key(t->number, i);
		part = (struct string_part){};
		memcpy(part.s, t->s + i * STRING_PART,
		       n < STRING_PART ? n : STRING_PART);
		if (!publish_once(maps.strings, &key, &part))
			return false;
	}
	return !t->program || publish_once(maps.programs, t->s, &t->number);
}

/* The string, which is there until it is put as often as it was got. */
static struct text *text_get(const void *s, __u32 size, bool program)
{
	__u64 hash = hash_text(s, size, program);
	struct text *t;

	for_each_match(t, &texts, by_text, hash)
		if (t->program == program && t->size == size &&
		    !memcmp(t->s, s, size))
			break;
	if (t) {
		t->refs++;
		return t;
	}
	t = text_new(next_number(), s, size, program);
	if (text_publish(t))
		return t;
	text_put(t);
	return NULL;
}

static bool read_name(int strings, __u64 n, char name[DNS_NAME])
{
	struct string_part part;
	__u32 i, len;
	__u64 key;

	for (i = 0; i < STRING_PARTS(DNS_NAME); i++) {
		key = string_key(n, i);
		if (bpf_map_lookup_elem(strings, &key, &part))
			return false;
		len = strnlen(part.s, STRING_PART);
		if (i * STRING_PART + len >= DNS_NAME)
			return false;
		memcpy(name + i * STRING_PART, part.s, len);
		name[i * STRING_PART + len] = '\0';
		if (len < STRING_PART)
			return true;
	}
	return false;
}

static bool read_program(int strings, __u64 n, struct program *program)
{
	struct string_part parts[STRING_PARTS(sizeof(*program))];
	__u32 i;
	__u64 key;

	for (i = 0; i < STRING_PARTS(sizeof(*program)); i++) {
		key = string_key(n, i);
		if (bpf_map_lookup_elem(strings, &key, &parts[i]))
			return false;
	}
	memcpy(program, parts, sizeof(*program));
	return true;
}

/* A string that the daemon before has left. */
static struct text *text_load(__u64 n, bool program)
{
	struct program who;
	char name[DNS_NAME];
	struct text *t;

	for_each_match(t, &numbers, by_number, hash_number(n))
		if (t->number == n)
			break;
	if (t) {
		t->refs++;
		return t;
	}
	if (program)
		return read_program(maps.strings, n, &who) ?
			       text_new(n, &who, sizeof(who), true) :
			       NULL;
	return read_name(maps.strings, n, name) ?
		       text_new(n, name, strlen(name) + 1, false) :
		       NULL;
}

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
	link_del(&o->link);
	if (o->n) {
		link_add(&o->link, &side->by_count[o->n]);
	} else {
		pool_del(&owners, &o->object);
		pool_free(&owners, &o->object);
	}
	while (side->most && link_empty(&side->by_count[side->most]))
		side->most--;
}

/* The entry is the latest of this owner from now on. There are never more owners
 * than entries.
 */
static void set_latest(struct entry *e)
{
	const struct domain_key *key = &e->domain->key;
	struct side *side = key->kind == ASKED_BY_LAN ? &lan : &host;
	__u64 id = side == &lan ? key->who : e->program->number;
	__u64 hash = hash_of(&id, sizeof(id), seed + (side == &lan));
	struct owner *o;

	for_each_match(o, &owners, object, hash)
		if (o->side == side && o->id == id)
			break;
	if (o && o == e->owner) {
		link_move(&e->link, &o->entries);
		return;
	}
	link_del(&e->link);
	if (e->owner)
		count_owner(e->owner, -1);
	if (!o) {
		o = pool_get(&owners);
		link_init(&o->link);
		link_init(&o->entries);
		o->side = side;
		o->id = id;
		o->n = 0;
		pool_add(&owners, &o->object, hash);
	}
	link_add(&e->link, &o->entries);
	e->owner = o;
	count_owner(o, 1);
}

static struct domain *find_domain(const struct domain_key *key, __u64 hash)
{
	struct domain *d;

	for_each_match(d, &domains, object, hash)
		if (!memcmp(&d->key, key, sizeof(*key)))
			return d;
	return NULL;
}

static __u64 hash_entry(const struct domain *d, const struct text *name)
{
	return hash_of(&name->number, sizeof(name->number), d->object.hash);
}

static struct entry *find_entry(const struct domain *d, const struct text *name)
{
	__u64 hash = hash_entry(d, name);
	struct entry *e;

	for_each_match(e, &entries, object, hash)
		if (e->domain == d && e->name == name)
			return e;
	return NULL;
}

/* where the first with must is after this link, as known_domain has it */
static __u32 must_after(const struct link *l, const struct domain *d)
{
	if (l->next == &d->must)
		return 0;
	return place_of(container_of(l->next, struct entry, in_must)) + 1;
}

static bool write_record(const struct entry *e)
{
	const struct domain_key *key = &e->domain->key;
	struct record r = { .order = e->order,
			    .ip = key->ip,
			    .who = key->who,
			    .program = e->program ? e->program->number : 0,
			    .name = e->name->number,
			    .kind = key->kind,
			    .flushed = flushed,
			    .next = e->next };
	__u32 at = place_of(e);

	return publish(maps.records, &at, &r);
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

	if (!publish(maps.domains, &d->key, &known))
		return false;
	d->known = known;
	return true;
}

/* The entry is of this name from now on, but nobody's yet; nothing of it is
 * written. It has the caller's hold on the name.
 */
static void set_name(struct entry *e, const struct domain_key *key,
		     struct text *name, __u64 bits)
{
	__u64 hash = hash_of(key, sizeof(*key), seed);
	struct domain *d = find_domain(key, hash);

	if (!d) {
		d = pool_get(&domains);
		link_init(&d->names);
		link_init(&d->must);
		d->must_bits = 0;
		d->known = (struct known_domain){};
		d->key = *key;
		pool_add(&domains, &d->object, hash);
	}
	pool_add(&entries, &e->object, hash_entry(d, name));
	link_init(&e->link);
	link_init(&e->in_names);
	link_init(&e->in_must);
	link_add(&e->in_names, &d->names);
	e->owner = NULL;
	e->domain = d;
	e->name = name;
	e->program = NULL;
	e->bits = bits;
	e->next = 0;
	if (bits & conf->must) {
		link_add(&e->in_must, d->must.next);
		d->must_bits |= bits & conf->must;
		e->next = must_after(&e->in_must, d);
	}
}

static void leave_must(struct entry *e)
{
	struct link *before = e->in_must.prev, *l;
	struct domain *d = e->domain;
	struct entry *b;
	__u64 bits = 0;

	link_del(&e->in_must);
	if (before != &d->must) {
		b = container_of(before, struct entry, in_must);
		b->next = must_after(before, d);
		write_record(b);
	}
	for (l = d->must.next; l != &d->must && bits != d->must_bits;
	     l = l->next)
		bits |= container_of(l, struct entry, in_must)->bits &
			conf->must;
	d->must_bits = bits;
}

static void drop(struct entry *e)
{
	struct domain *d = e->domain;
	__u32 at = place_of(e);

	if (!link_empty(&e->in_must))
		leave_must(e);
	link_del(&e->in_names);
	if (link_empty(&d->names)) {
		unpublish(maps.domains, &d->key);
		pool_del(&domains, &d->object);
		pool_free(&domains, &d->object);
	} else {
		tell(d);
	}
	unpublish(maps.records, &at);
	link_del(&e->link);
	count_owner(e->owner, -1);
	text_put(e->program);
	text_put(e->name);
	pool_del(&entries, &e->object);
	pool_free(&entries, &e->object);
}

static void lose_one(struct side *side)
{
	struct owner *o = container_of(side->by_count[side->most].next,
				       struct owner, link);

	drop(container_of(o->entries.next, struct entry, link));
}

/* The name that gives the address conditions besides these: one with must, which
 * stays, or else the last. There is one if the known bits are not these.
 */
static struct text *other_name(const struct domain *d, __u64 bits)
{
	const struct entry *e;
	struct link *l;

	for (l = d->must.next; l != &d->must; l = l->next) {
		e = container_of(l, struct entry, in_must);
		if (e->bits & conf->must & ~bits)
			return e->name;
	}
	return container_of(d->names.prev, struct entry, in_names)->name;
}

/* Returns whether to who asked the address stood for other conditions; other: by
 * which name. program: NULL for a LAN host.
 */
static bool record_put(const struct domain_key *key, struct text *name,
		       struct text *program, __u64 bits, char other[DNS_NAME])
{
	struct side *asking = key->kind == ASKED_BY_LAN ? &lan : &host;
	struct side *beside = asking == &lan ? &host : &lan;
	struct domain *d = find_domain(key, hash_of(key, sizeof(*key), seed));
	struct entry *e = d ? find_entry(d, name) : NULL;
	bool conflict = d && d->known.bits != bits;

	/* now: it may be what makes room */
	if (conflict)
		strscpy(other, other_name(d, bits)->s, DNS_NAME);
	if (e) {
		link_move(&e->in_names, &d->names);
	} else {
		if (pool_full(&entries))
			lose_one(beside->n > DOMAINS_MAX / 2 ? beside : asking);
		e = pool_get(&entries);
		name->refs++;
		set_name(e, key, name, bits);
	}
	if (program)
		program->refs++;
	text_put(e->program);
	e->program = program;
	e->order = ++last;
	set_latest(e);
	if (!write_record(e) || !tell(e->domain)) {
		pr_ratelimited(LOG_WARNING, "failed to record address: %s",
			       strerror(errno));
		drop(e);
		return false;
	}
	return conflict;
}

static __u32 times_flushed(void)
{
	__u32 n = 0;

	if (bpf_map_lookup_elem(maps.flushes, &(__u32){ 0 }, &n))
		die("map flushes: %s", strerror(errno));
	return n;
}

static bool put_host(const struct dns_query_src *query, struct domain_key *key,
		     struct text *name, __u64 bits, char other[DNS_NAME])
{
	struct text *program =
		text_get(&query->program, sizeof(query->program), true);
	bool conflict = false;

	if (!program) {
		pr_ratelimited(LOG_WARNING, "failed to record address: %s",
			       strerror(errno));
		return false;
	}
	key->kind = ASKED_BY_PROCESS;
	key->who = query->noted.source;
	if (key->who)
		conflict |= record_put(key, name, program, bits, other);
	key->kind = ASKED_BY_PROGRAM;
	key->who = program->number;
	if (query->program.proc[0])
		conflict |= record_put(key, name, program, bits, other);
	text_put(program);
	return conflict;
}

/* To who asked, the address stands for the name asked last, besides those with
 * must. Whether it stood for other conditions, to the process or to the program,
 * is what is returned.
 */
bool records_put(const struct dns_query_src *query, const struct ip *ip,
		 const char *asked, char other[DNS_NAME])
{
	__u64 bits = domain_bits(conf, asked);
	struct domain_key key = { .ip = *ip };
	struct text *name;
	bool conflict;

	if (times_flushed() != flushed) {
		while (host.n)
			lose_one(&host);
		while (lan.n)
			lose_one(&lan);
		flushed = times_flushed();
	}
	name = text_get(asked, strlen(asked) + 1, false);
	if (!name) {
		pr_ratelimited(LOG_WARNING, "failed to record address: %s",
			       strerror(errno));
		return false;
	}
	if (from_device(query)) {
		key.kind = ASKED_BY_LAN;
		key.who = query->noted.source;
		conflict = record_put(&key, name, NULL, bits, other);
	} else {
		conflict = put_host(query, &key, name, bits, other);
	}
	text_put(name);
	return conflict;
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

/* Which places are in use, by the age of what stands there. */
static struct aged *find_used(__u32 *n)
{
	struct aged *all = calloc(DOMAINS_MAX, sizeof(*all));
	struct record r;
	__u32 i;

	if (!all)
		die("out of memory");
	for (i = 0, *n = 0; i < DOMAINS_MAX; i++) {
		if (!published(maps.records, &i, &r)) {
			if (errno != ENOENT)
				die("map records: %s", strerror(errno));
			continue;
		}
		if (r.flushed != flushed) {
			unpublish(maps.records, &i);
			continue;
		}
		while (entries.used < i)
			pool_free(&entries, pool_at(&entries, entries.used++));
		entries.used++;
		all[(*n)++] = (struct aged){ r.order, i };
	}
	qsort(all, *n, sizeof(*all), by_age);
	return all;
}

static void load_record(__u32 place)
{
	struct entry *e = pool_at(&entries, place);
	struct text *name, *program = NULL;
	struct domain_key key = {};
	struct record r;

	if (!published(maps.records, &place, &r))
		die("map records: %s", strerror(errno));
	name = text_load(r.name, false);
	if (name && r.kind != ASKED_BY_LAN)
		program = text_load(r.program, true);
	if (!name || (r.kind != ASKED_BY_LAN && !program))
		die("map strings: %s", strerror(errno));
	key.ip = r.ip;
	key.who = r.who;
	key.kind = r.kind;
	set_name(e, &key, name, domain_bits(conf, name->s));
	e->program = program;
	e->order = r.order;
	last = r.order;
	set_latest(e);
	if (e->next != r.next && !write_record(e))
		die("map records: %s", strerror(errno));
}

/* the keys of the strings that no record has: the daemon was killed before it
 * could write the one or delete the other
 */
struct left {
	void *keys;
	size_t n, size;
};

static void left_add(struct left *l, const void *key)
{
	if (!(l->n & (l->n - 1))) {
		l->keys = reallocarray(l->keys, l->n ? 2 * l->n : 1, l->size);
		if (!l->keys)
			die("out of memory");
	}
	memcpy((char *)l->keys + l->n++ * l->size, key, l->size);
}

static bool in_use(__u64 n)
{
	struct text *t;

	for_each_match(t, &numbers, by_number, hash_number(n))
		if (t->number == n)
			return true;
	return false;
}

static void each_string(void *ctx, const void *key, const void *value)
{
	(void)value;
	if (!in_use(string_number(*(const __u64 *)key)))
		left_add(ctx, key);
}

static void each_program(void *ctx, const void *key, const void *value)
{
	if (!in_use(*(const __u64 *)value))
		left_add(ctx, key);
}

static void sweep_left(int fd, size_t key_size, size_t value_size,
		       void (*each)(void *ctx, const void *key,
				    const void *value))
{
	struct left l = { .size = key_size };

	entries_each(fd, key_size, value_size, each, &l);
	while (l.n)
		unpublish(fd, (char *)l.keys + --l.n * l.size);
	free(l.keys);
}

static void side_init(struct side *side)
{
	*side = (struct side){
		.by_count = vcalloc(DOMAINS_MAX + 1, sizeof(struct link)),
	};
	if (!side->by_count)
		die("out of memory");
}

/* What was answered holds under this configuration as well, by the conditions
 * that name the domains now. The configuration before keeps what its programs
 * look up. Nobody writes the records any more: the daemon that did has gone.
 */
void records_init(const struct record_maps *m)
{
	struct aged *all;
	struct entry *e;
	__u32 n, i;

	if (getrandom(&seed, sizeof(seed), 0) != sizeof(seed))
		die("getrandom: %s", strerror(errno));
	maps = *m;
	flushed = times_flushed();
	take_numbers();
	pool_init(&entries, sizeof(struct entry));
	pool_init(&domains, sizeof(struct domain));
	pool_init(&owners, sizeof(struct owner));
	pool_init(&texts, 0);
	pool_init(&numbers, 0);
	side_init(&host);
	side_init(&lan);

	all = find_used(&n);
	for (i = 0; i < n; i++)
		load_record(all[i].place);
	for (i = 0; i < n; i++) {
		e = pool_at(&entries, all[i].place);
		if (e->in_names.next == &e->domain->names && !tell(e->domain))
			die("map domains: %s", strerror(errno));
	}
	free(all);
	sweep_left(maps.programs, sizeof(struct program), sizeof(__u64),
		   each_program);
	sweep_left(maps.strings, sizeof(__u64), sizeof(struct string_part),
		   each_string);
}

bool record_read(const struct record_maps *m, const struct domain_key *key,
		 __u32 place, struct asked *a)
{
	struct record r;

	*a = (struct asked){};
	if (!published(m->records, &place, &r) || r.who != key->who ||
	    r.kind != key->kind || memcmp(&r.ip, &key->ip, sizeof(r.ip)))
		return false;
	a->next = r.next;
	return read_name(m->strings, r.name, a->name) &&
	       (r.kind == ASKED_BY_LAN ||
		read_program(m->strings, r.program, &a->program));
}
