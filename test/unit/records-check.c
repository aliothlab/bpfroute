// SPDX-License-Identifier: GPL-2.0-only
/* records-check: who asked for what, against tables of this program's own in
 * place of the kernel's. It runs without privileges.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <bpf/bpf.h>
#include "../../src/publish.h"

#define SIZE 128
#define KEY_MAX 128

struct fake {
	size_t key, value;
	int n;
	char keys[SIZE][KEY_MAX], values[SIZE][512];
};

enum { PROCESS, PROGRAM, LAN, OLD_PROCESS, OLD_PROGRAM, OLD_LAN, FLUSHES };

static struct fake maps[7];
static int refuse;

static int find_key(const struct fake *m, const void *key)
{
	int i;

	for (i = 0; i < m->n && memcmp(m->keys[i], key, m->key); i++)
		;
	return i < m->n ? i : -1;
}

static int fake_lookup(int fd, const void *key, void *value)
{
	int i = find_key(&maps[fd], key);

	if (i < 0)
		return -1;
	memcpy(value, maps[fd].values[i], maps[fd].value);
	return 0;
}

bool publish_data(int fd, const void *key, const void *value, size_t size)
{
	struct fake *m = &maps[fd];
	int i = find_key(m, key);

	if (size != m->value || refuse || (i < 0 && m->n == SIZE))
		return false;
	if (i < 0)
		i = m->n++;
	memcpy(m->keys[i], key, m->key);
	memcpy(m->values[i], value, m->value);
	return true;
}

bool published_data(int fd, const void *key, void *value, size_t size)
{
	return size == maps[fd].value && !fake_lookup(fd, key, value);
}

void unpublish(int fd, const void *key)
{
	struct fake *m = &maps[fd];
	int i = find_key(m, key);

	if (i < 0)
		return;
	m->n--;
	memcpy(m->keys[i], m->keys[m->n], m->key);
	memcpy(m->values[i], m->values[m->n], m->value);
}

static int fake_next(int fd, const void *key, void *next)
{
	int i = key ? find_key(&maps[fd], key) + 1 : 0;

	if (i >= maps[fd].n)
		return -1;
	memcpy(next, maps[fd].keys[i], maps[fd].key);
	return 0;
}

static int fake_info(int fd, struct bpf_map_info *info, __u32 *len)
{
	(void)fd;
	(void)len;
	info->max_entries = SIZE;
	return 0;
}

#define bpf_map_lookup_elem fake_lookup
#define bpf_map_get_next_key fake_next
#define bpf_map_get_info_by_fd fake_info
#include "../../src/records.c"

struct conf conf;
static int failed;

static void check(const char *what, bool ok)
{
	if (!ok) {
		failed++;
		printf("# FAIL %s\n", what);
	}
}

void log_die(const char *fmt, ...)
{
	(void)fmt;
	exit(1);
}

void log_line(int level, const char *fmt, ...)
{
	(void)level;
	(void)fmt;
}

bool log_allowed(struct ratelimit *limit)
{
	(void)limit;
	return false;
}

/* The configuration under test: the length of a name is its condition. */
static __u64 factor = 1;

__u64 conf_domain_bits(const struct conf *c, const char *name)
{
	(void)c;
	return strlen(name) * factor;
}

static struct dns_query_src process(__u64 pid, __u64 cgroup, const char *proc)
{
	struct dns_query_src q = { .who = pid, .program.cgroup = cgroup };

	strcpy(q.program.proc, proc);
	return q;
}

static bool answer(const struct dns_query_src *q, __u32 addr, const char *name)
{
	return records_put(q, &(struct ip){ .a[3] = addr },
			   conf_domain_bits(&conf, name), name);
}

/* what a table says of an address, -1 for nothing */
static long long bits_of(int fd, const struct dns_query_src *q, __u32 addr)
{
	struct domain_key key = { .ip.a[3] = addr, .who = q->who };
	struct program_key program = { .ip.a[3] = addr, .program = q->program };
	struct addr_domain d;

	if (fake_lookup(fd,
			fd == PROGRAM || fd == OLD_PROGRAM ? (void *)&program :
							     (void *)&key,
			&d))
		return -1;
	return d.known.bits;
}

static void reset(void)
{
	static const struct record_maps fds = { PROCESS, PROGRAM, LAN,
						FLUSHES };
	int i;

	for (i = 0; i < FLUSHES; i++) {
		maps[i].n = 0;
		maps[i].key = i % 3 == PROGRAM ? sizeof(struct program_key) :
						 sizeof(struct domain_key);
		maps[i].value = sizeof(struct addr_domain);
	}
	maps[FLUSHES] = (struct fake){ .key = 4, .value = 4, .n = 1 };
	records_init(&fds);
}

static void who_asked(void)
{
	struct dns_query_src a = process(1, 10, "a"), b = process(2, 10, "a"),
			     c = process(3, 10, "c"), d = process(4, 11, "a"),
			     none = process(5, 10, ""),
			     lan = { .who = 1, .ifindex = 3 };

	reset();
	check("the first answer is no conflict", !answer(&a, 1, "x"));
	check("nor is the same again", !answer(&a, 1, "y"));
	check("another domain is", answer(&a, 1, "xy"));
	check("so it is when another process of the program asks",
	      answer(&b, 1, "x"));
	check("but not when another program does", !answer(&c, 1, "xyz"));
	check("each process has its own",
	      bits_of(PROCESS, &a, 1) == 2 && bits_of(PROCESS, &b, 1) == 1);
	check("the program has the last", bits_of(PROGRAM, &a, 1) == 1);
	check("another program has its own",
	      bits_of(PROGRAM, &c, 1) == 3 && bits_of(PROGRAM, &d, 1) == -1 &&
		      bits_of(LAN, &lan, 1) == -1);
	answer(&lan, 1, "xyz");
	check("a LAN host has its own",
	      bits_of(LAN, &lan, 1) == 3 && bits_of(PROCESS, &a, 1) == 2);
	answer(&none, 1, "xyzw");
	check("without a file name there is no program",
	      bits_of(PROCESS, &none, 1) == 4 && maps[PROGRAM].n == 2);
}

/* One asks for ever more; who asked for less than its share loses nothing. */
static void fair(void)
{
	struct dns_query_src few = process(1, 10, "few"),
			     some = process(2, 11, "some"),
			     lan1 = { .who = 1, .ifindex = 3 },
			     lan2 = { .who = 2, .ifindex = 3 };
	struct dns_query_src many = process(0, 12, "many");
	bool kept = true, latest = true;
	__u32 i, j;

	reset();
	for (i = 0; i < 4; i++) {
		answer(&few, i, "few");
		answer(&some, i, "some");
		answer(&lan1, i, "lan");
	}
	for (i = 100; i < 5000; i++) {
		many.who = i;
		answer(&many, i, "a domain");
		answer(&lan2, i, "a domain");
		for (j = 0; j < 4; j++)
			kept &= bits_of(PROCESS, &few, j) == 3 &&
				bits_of(PROGRAM, &few, j) == 3 &&
				bits_of(PROCESS, &some, j) == 4 &&
				bits_of(PROGRAM, &some, j) == 4 &&
				bits_of(LAN, &lan1, j) == 3;
		latest &= bits_of(PROCESS, &many, i) == 8 &&
			  bits_of(PROGRAM, &many, i) == 8 &&
			  bits_of(LAN, &lan2, i) == 8;
	}
	check("whoever asks for less keeps everything", kept);
	check("what was answered last is there", latest);
	many.who = 4999;
	check("the one with the most loses its oldest",
	      bits_of(PROGRAM, &many, 100) == -1 &&
		      bits_of(PROGRAM, &many, 5000 - (SIZE - 8 - ROOM)) == 8);
	check("no more than has to", maps[PROCESS].n > SIZE - ROOM &&
					     maps[PROGRAM].n > SIZE - ROOM &&
					     maps[LAN].n > SIZE - ROOM);
}

static void refused(void)
{
	struct dns_query_src a = process(1, 10, "a");
	bool right = true;
	__u32 i;

	reset();
	for (i = 0; i < 1000; i++) {
		refuse = i % 3 == 0;
		answer(&a, i % 100, "x");
		refuse = 0;
		answer(&a, 200, "xy");
		right &= bits_of(PROCESS, &a, 200) == 2;
	}
	check("a write that fails leaves the rest right", right);
}

static void carried(void)
{
	static const struct record_maps from = { OLD_PROCESS, OLD_PROGRAM,
						 OLD_LAN, FLUSHES };
	struct dns_query_src a = process(1, 10, "a"), b = process(2, 11, "b"),
			     lan = { .who = 7, .ifindex = 3 };
	__u32 i, flushes = 1;

	reset();
	answer(&a, 1, "x");
	*(__u32 *)maps[FLUSHES].values[0] = flushes;
	answer(&a, 2, "xy");
	answer(&lan, 2, "xyz");
	for (i = 0; i < SIZE - 1; i++)
		answer(&b, 1000 + i, "b");
	for (i = 0; i < 3; i++)
		maps[OLD_PROCESS + i] = maps[i];
	for (i = 0; i < 3; i++)
		maps[i].n = 0;
	factor = 16;
	records_init(&(struct record_maps){ PROCESS, PROGRAM, LAN, FLUSHES });
	records_carry(&from);
	check("what a name stands for now",
	      bits_of(PROCESS, &a, 2) == 32 && bits_of(PROGRAM, &a, 2) == 32 &&
		      bits_of(LAN, &lan, 2) == 48);
	check("the tables of before stay as they are",
	      bits_of(OLD_PROCESS, &a, 2) == 2);
	check("what was flushed stays behind", bits_of(PROCESS, &a, 1) == -1);
	for (i = 0; i < 10; i++)
		answer(&b, 2000 + i, "b");
	check("the oldest of the most goes first here as well",
	      bits_of(PROGRAM, &b, 1000) == -1 &&
		      bits_of(PROGRAM, &b, 1000 + SIZE - 2) == 16 &&
		      bits_of(PROGRAM, &a, 2) == 32);
	check("an answer with the same name is no conflict",
	      !answer(&a, 2, "xy"));
	factor = 1;
}

int main(void)
{
	who_asked();
	fair();
	refused();
	carried();
	printf("%s [DOM-10] an address stands for what its own asker was told, however much others ask\n",
	       failed ? "not ok" : "ok");
	return failed != 0;
}
