// SPDX-License-Identifier: GPL-2.0-or-later
/* The monitor: tells, on a loopback port, what the kernel programs decide, as
 * they decide it, in the form that doc/monitor.md lays down, and hands out the
 * page that shows it. It runs as a child of the daemon, keeps nothing of its
 * parent's but the stream of events, and gives up every privilege and the file
 * system before it listens to anyone.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "monitor: " __VA_ARGS__
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/landlock.h>
#include <malloc.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <systemd/sd-bus.h>
#include <time.h>
#include <unistd.h>

#include "address.h"
#include "answers.h"
#include "child.h"
#include "conf.h"
#include "domain.h"
#include "entry.h"
#include "monitor.h"
#include "pin.h"
#include "publish.h"
#include "records.h"
#include "stats.h"
#include "units.h"
#include "vcalloc.h"
#include "bpf/event.h"
#include "bpf/stats.h"
#include "lib/compiler.h"
#include "lib/log.h"

#define VERSION_OF_EVENTS 1

enum dir { DIR_OUT, DIR_IN, DIR_LAN };
static const char *const dir_name[] = { "out", "in", "lan" };

struct addr {
	uint8_t fam, b[16];
};

static double now_s(void)
{
	struct timespec t;

	clock_gettime(CLOCK_REALTIME, &t);
	return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static struct addr addr_v4(const void *p)
{
	struct addr a = { 4, { 0 } };

	memcpy(a.b, p, 4);
	return a;
}

static struct addr addr_v6(const void *p)
{
	static const uint8_t mapped[12] = { 0, 0, 0, 0, 0,    0,
					    0, 0, 0, 0, 0xff, 0xff };
	struct addr a = { 6, { 0 } };

	if (!memcmp(p, mapped, 12))
		return addr_v4((const uint8_t *)p + 12);
	memcpy(a.b, p, 16);
	return a;
}

static int addr_eq(const struct addr *x, const struct addr *y)
{
	return x->fam == y->fam && !memcmp(x->b, y->b, 16);
}

static const char *addr_str(const struct addr *a, char *buf)
{
	if (!inet_ntop(a->fam == 4 ? AF_INET : AF_INET6, a->b, buf,
		       INET6_ADDRSTRLEN))
		buf[0] = 0;
	return buf;
}

/* head and next count from 1, 0 is the end */
struct tab {
	unsigned int nb, cap, clock;
	size_t ks, vs;
	int *head, *next;
	uint8_t *used, *keys, *vals;
};

static void *tab_key(const struct tab *t, unsigned int i)
{
	return t->keys + (size_t)i * t->ks;
}

static void *tab_val(const struct tab *t, unsigned int i)
{
	return t->vals + (size_t)i * t->vs;
}

static void tab_init(struct tab *t, unsigned int cap, size_t ks, size_t vs)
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
		exit(1);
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

static void *tab_get(const struct tab *t, const void *k)
{
	int i = tab_find(t, k);

	return i < 0 ? NULL : tab_val(t, (unsigned int)i);
}

static void *tab_put(struct tab *t, const void *k)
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

/* the entry that tab_put() would overwrite for a new key, if any */
static int tab_victim(const struct tab *t)
{
	unsigned int h;

	for (h = 0; h < 64; h++) {
		if (!t->used[(t->clock + h) % t->cap])
			return -1;
	}
	return (int)(t->clock % t->cap);
}

static void tab_del(struct tab *t, const void *k)
{
	int i = tab_find(t, k);

	if (i >= 0)
		tab_unlink(t, i);
}

struct machine {
	struct addr a;
	char name[64];
};

static struct machine machines[64];
static int nmachines;
static double last_machines;

static int machined_call(sd_bus *bus, sd_bus_message **reply,
			 const char *method, const char *name)
{
	sd_bus_message *m = NULL;
	int r;

	r = sd_bus_message_new_method_call(bus, &m, "org.freedesktop.machine1",
					   "/org/freedesktop/machine1",
					   "org.freedesktop.machine1.Manager",
					   method);
	if (r >= 0)
		r = sd_bus_message_set_auto_start(m, 0);
	if (r >= 0 && name)
		r = sd_bus_message_append(m, "s", name);
	if (r >= 0)
		r = sd_bus_call(bus, m, 2000000, NULL, reply);
	sd_bus_message_unref(m);
	return r;
}

static void add_machine(const char *name, int fam, const void *b, size_t sz)
{
	struct machine *m = &machines[nmachines];

	if (nmachines >= 64)
		return;
	if (fam == AF_INET && sz == 4)
		m->a = addr_v4(b);
	else if (fam == AF_INET6 && sz == 16)
		m->a = addr_v6(b);
	else
		return;
	snprintf(m->name, sizeof(m->name), "%s", name);
	nmachines++;
}

static void machine_addresses(sd_bus *bus, const char *name)
{
	sd_bus_message *m = NULL;
	const void *b;
	size_t sz;
	int fam;

	if (machined_call(bus, &m, "GetMachineAddresses", name) < 0 ||
	    sd_bus_message_enter_container(m, 'a', "(iay)") < 0)
		goto out;
	while (sd_bus_message_enter_container(m, 'r', "iay") > 0) {
		if (sd_bus_message_read(m, "i", &fam) < 0 ||
		    sd_bus_message_read_array(m, 'y', &b, &sz) < 0 ||
		    sd_bus_message_exit_container(m) < 0)
			break;
		add_machine(name, fam, b, sz);
	}
out:
	sd_bus_message_unref(m);
}

static void machines_refresh(void)
{
	const char *name, *class, *service, *path;
	sd_bus_message *list = NULL;
	sd_bus *bus = NULL;

	last_machines = now_s();
	if (sd_bus_open_system(&bus) < 0)
		return;
	nmachines = 0;
	if (machined_call(bus, &list, "ListMachines", NULL) < 0 ||
	    sd_bus_message_enter_container(list, 'a', "(ssso)") < 0)
		goto out;
	while (sd_bus_message_read(list, "(ssso)", &name, &class, &service,
				   &path) > 0)
		machine_addresses(bus, name);
out:
	sd_bus_message_unref(list);
	sd_bus_flush_close_unref(bus);
}

/* A container that is not known may have been started a moment ago. */
static const char *machine_of(const struct addr *a)
{
	double age = now_s() - last_machines;
	int i;

	for (i = 0; i < nmachines && !addr_eq(a, &machines[i].a); i++)
		;
	if (age <= (i < nmachines ? 20 : 5))
		return i < nmachines ? machines[i].name : NULL;
	machines_refresh();
	for (i = 0; i < nmachines; i++) {
		if (addr_eq(a, &machines[i].a))
			return machines[i].name;
	}
	return NULL;
}

/* ---- services ---- */
/* No more than this is looked at for one cgroup: whoever is given a cgroup may
 * make any number in it, one inside the other.
 */
#define CGROUP_DEPTH 24
#define CGROUPS_SEEN 8192
#define CGROUP_OPEN (O_RDONLY | O_DIRECTORY | O_CLOEXEC)

struct service {
	char name[UNIT_NAME];
};

static struct tab services;

/* Whether the cgroup is below this directory, which is closed. Its number is
 * that of its directory. The innermost service on the way there is what it is of.
 */
static bool find_cgroup(int fd, uint64_t cgroup, struct service *s, int depth,
			int *left)
{
	DIR *dir = fd < 0 ? NULL : fdopendir(fd);
	const struct dirent *e;
	bool found = false;
	size_t len;
	int below;

	while (dir && !found && *left > 0 && (e = readdir(dir))) {
		if (e->d_type != DT_DIR || !strcmp(e->d_name, ".") ||
		    !strcmp(e->d_name, ".."))
			continue;
		--*left;
		found = e->d_ino == cgroup;
		if (!found && depth) {
			below = openat(dirfd(dir), e->d_name, CGROUP_OPEN);
			found = find_cgroup(below, cgroup, s, depth - 1, left);
		}
		len = strlen(e->d_name);
		if (found && !s->name[0] && len > strlen(".service") &&
		    !strcmp(e->d_name + len - strlen(".service"), ".service"))
			snprintf(s->name, sizeof(s->name), "%s", e->d_name);
	}
	if (dir)
		closedir(dir);
	return found;
}

/* A number is never given again and a cgroup keeps its place, so what was found
 * once stays true, also when the cgroup is gone.
 */
static const char *service_of(uint64_t cgroup)
{
	int left = CGROUPS_SEEN;
	struct service *s;

	if (!cgroup)
		return NULL;
	s = tab_get(&services, &cgroup);
	if (!s) {
		s = tab_put(&services, &cgroup);
		find_cgroup(open(CGROUP, CGROUP_OPEN), cgroup, s, CGROUP_DEPTH,
			    &left);
	}
	return s->name;
}

/* ---- MaxMind DB ---- */
enum {
	MM_POINTER = 1,
	MM_STRING = 2,
	MM_UINT16 = 5,
	MM_UINT32 = 6,
	MM_MAP = 7,
	MM_UINT64 = 9,
	MM_ARRAY = 11,
	MM_BOOL = 14,
};

struct mmdb {
	const uint8_t *p;
	size_t n, tree, data;
	uint32_t nodes, rec;
	int v6;
	time_t mt;
	ino_t ino;
};

struct mmv {
	int type, ptr;
	uint32_t size;
	size_t at, next;
};

static uint32_t be_bytes(const uint8_t *p, size_t n, uint32_t x)
{
	for (size_t i = 0; i < n; i++)
		x = x << 8 | p[i];
	return x;
}

static int mm_head(const struct mmdb *m, size_t o, struct mmv *v, int depth);

static int mm_pointer(const struct mmdb *m, size_t o, uint8_t c, struct mmv *v,
		      int depth)
{
	static const uint32_t base[] = { 0, 0, 2048, 526336, 0 };
	size_t extra = ((c >> 3) & 3u) + 1;
	uint32_t ptr;

	if (o + extra > m->n || depth)
		return 0;
	ptr = be_bytes(m->p + o, extra, extra == 4 ? 0 : c & 7u) + base[extra];
	if (!mm_head(m, m->data + ptr, v, 1))
		return 0;
	v->ptr = 1;
	v->next = o + extra;
	return 1;
}

static int mm_head(const struct mmdb *m, size_t o, struct mmv *v, int depth)
{
	static const uint32_t base[] = { 0, 29, 285, 65821 };
	int type, inl;
	uint32_t size;
	size_t extra;
	uint8_t c;

	if (o >= m->n)
		return 0;
	c = m->p[o++];
	type = c >> 5;
	if (type == MM_POINTER)
		return mm_pointer(m, o, c, v, depth);
	if (!type) {
		if (o >= m->n)
			return 0;
		type = 7 + m->p[o++];
	}
	size = c & 31;
	if (size >= 29) {
		extra = size - 28;
		if (o + extra > m->n)
			return 0;
		size = be_bytes(m->p + o, extra, 0) + base[extra];
		o += extra;
	}
	inl = type != MM_MAP && type != MM_ARRAY && type != MM_BOOL;
	if (inl && (size > m->n || o + size > m->n))
		return 0;
	*v = (struct mmv){ type, 0, size, o, inl ? o + size : o };
	return 1;
}

static size_t mm_skip(const struct mmdb *m, size_t o, int depth)
{
	struct mmv v;
	uint32_t n;

	if (depth > 16 || !mm_head(m, o, &v, 0))
		return 0;
	if (v.ptr || (v.type != MM_MAP && v.type != MM_ARRAY))
		return v.next;
	n = v.type == MM_MAP ? v.size * 2 : v.size;
	o = v.at;
	for (uint32_t i = 0; i < n && o; i++)
		o = mm_skip(m, o, depth + 1);
	return o;
}

static size_t mm_get(const struct mmdb *m, size_t o, const char *key)
{
	size_t q, kl = strlen(key);
	struct mmv v, k;

	if (!o || !mm_head(m, o, &v, 0) || v.type != MM_MAP)
		return 0;
	q = v.at;
	for (uint32_t i = 0; i < v.size && q; i++) {
		if (!mm_head(m, q, &k, 0))
			return 0;
		if (k.type == MM_STRING && k.size == kl &&
		    !memcmp(m->p + k.at, key, kl))
			return k.next;
		q = mm_skip(m, k.next, 0);
	}
	return 0;
}

static int mm_str(const struct mmdb *m, size_t o, char *out, size_t n)
{
	struct mmv v;
	size_t l;

	out[0] = 0;
	if (!o || !mm_head(m, o, &v, 0) || v.type != MM_STRING)
		return 0;
	l = v.size < n - 1 ? v.size : n - 1;
	memcpy(out, m->p + v.at, l);
	out[l] = 0;
	return l > 0;
}

static uint32_t mm_uint(const struct mmdb *m, size_t o)
{
	struct mmv v;

	if (!o || !mm_head(m, o, &v, 0) || v.size > 8)
		return 0;
	if (v.type != MM_UINT16 && v.type != MM_UINT32 && v.type != MM_UINT64)
		return 0;
	return be_bytes(m->p + v.at, v.size, 0);
}

static void mm_close(struct mmdb *m)
{
	if (m->p)
		munmap((void *)m->p, m->n);
	memset(m, 0, sizeof(*m));
}

static size_t mm_meta(const struct mmdb *m)
{
	static const char mark[] = "\xab\xcd\xefMaxMind.com";
	size_t from = m->n > (128 << 10) ? m->n - (128 << 10) : 0;

	for (size_t i = m->n - 14; i > from; i--) {
		if (!memcmp(m->p + i, mark, 14))
			return i + 14;
	}
	return 0;
}

static void mm_open(struct mmdb *m, const char *path)
{
	void *p = MAP_FAILED;
	struct mmdb md;
	struct stat st;
	size_t meta;
	int fd;

	if (stat(path, &st)) {
		mm_close(m);
		return;
	}
	if (m->p && st.st_mtime == m->mt && st.st_ino == m->ino)
		return;
	mm_close(m);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return;
	errno = EBADMSG;
	if (st.st_size > 64)
		p = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_SHARED, fd,
			 0);
	close(fd);
	if (p == MAP_FAILED)
		return;
	madvise(p, (size_t)st.st_size, MADV_RANDOM);
	m->p = p;
	m->n = (size_t)st.st_size;
	m->mt = st.st_mtime;
	m->ino = st.st_ino;
	meta = mm_meta(m);
	md = *m;
	md.data = meta;
	m->nodes = mm_uint(&md, mm_get(&md, meta, "node_count"));
	m->rec = mm_uint(&md, mm_get(&md, meta, "record_size"));
	m->v6 = mm_uint(&md, mm_get(&md, meta, "ip_version")) == 6;
	m->tree = (size_t)m->nodes * m->rec / 4;
	m->data = m->tree + 16;
	if (!meta || !m->nodes ||
	    (m->rec != 24 && m->rec != 28 && m->rec != 32) || m->data >= meta) {
		mm_close(m);
		errno = EBADMSG;
	}
}

static uint32_t be24(const uint8_t *r)
{
	return (uint32_t)r[0] << 16 | (uint32_t)r[1] << 8 | r[2];
}

static uint32_t mm_child(const struct mmdb *m, uint32_t node,
			 unsigned int right)
{
	const uint8_t *r = m->p + (size_t)node * m->rec / 4;

	if (m->rec == 24)
		return be24(r + right * 3);
	if (m->rec == 32)
		return (uint32_t)r[right * 4] << 24 | be24(r + right * 4 + 1);
	if (right)
		return (uint32_t)(r[3] & 15) << 24 | be24(r + 4);
	return (uint32_t)(r[3] >> 4) << 24 | be24(r);
}

static size_t mm_lookup(const struct mmdb *m, const struct addr *a)
{
	unsigned int bits = m->v6 ? 128 : 32, right;
	uint8_t ip[16] = { 0 };
	uint32_t node = 0;
	size_t at;

	if (!m->p || (a->fam == 6 && !m->v6))
		return 0;
	if (a->fam == 4)
		memcpy(ip + (m->v6 ? 12 : 0), a->b, 4);
	else
		memcpy(ip, a->b, 16);
	for (unsigned int i = 0; i < bits && node < m->nodes; i++) {
		right = (unsigned int)ip[i / 8] >> (7 - i % 8) & 1;
		node = mm_child(m, node, right);
	}
	at = m->tree + node - m->nodes;
	return node > m->nodes && at < m->n ? at : 0;
}

struct row {
	uint64_t cookie;
	uint32_t id;
	uint8_t dir, proto;
	/* told as over, and may go on */
	bool silent;
	char *line;
};

/* What has been told lately. The beginning of what is still open goes to its
 * row when it is too old for this, and is told to a new page all the same.
 */
struct past {
	char *line;
	struct row *row;
	uint32_t id;
};

#define PAST_MAX 8000
#define PAST_BYTES (1024u * 1024)
#define OUT_BYTES (12u << 20)
static struct past past[PAST_MAX];
static int oldest, npast;
static size_t past_bytes;
#define NCLIENTS 16

struct client {
	int fd, sse, closing;
	double since;
	char in[2048];
	size_t inlen;
	char *out;
	size_t outlen, outcap;
};

static struct client clients[NCLIENTS];

/* How often the ring is read while a page is open; nothing wakes us for it. */
#define WATCHED_MS 100

static bool has_watchers(void)
{
	for (int i = 0; i < NCLIENTS; i++) {
		if (clients[i].fd > 0 && clients[i].sse)
			return true;
	}
	return false;
}

/* ---- JSON out ---- */
struct js {
	char b[4096];
	size_t n;
	bool cut;
};

static void __printf(2, 3) jraw(struct js *j, const char *fmt, ...)
{
	size_t room = sizeof(j->b) - j->n;
	va_list ap;
	int r;

	va_start(ap, fmt);
	r = vsnprintf(j->b + j->n, room, fmt, ap);
	va_end(ap);
	if (r < 0 || (size_t)r >= room)
		j->cut = true;
	if (r > 0)
		j->n += (size_t)r < room ? (size_t)r : room - 1;
}

static void jstr(struct js *j, const char *s)
{
	unsigned char c;

	if (!s || !*s) {
		jraw(j, "null");
		return;
	}
	jraw(j, "\"");
	for (; *s && j->n + 8 < sizeof(j->b); s++) {
		c = (unsigned char)*s;
		if (c == '"' || c == '\\')
			jraw(j, "\\%c", c);
		else if (c < 0x20)
			jraw(j, "\\u%04x", c);
		else
			j->b[j->n++] = *s;
	}
	j->b[j->n] = 0;
	if (*s)
		j->cut = true;
	jraw(j, "\"");
}

static void client_send(struct client *c, const char *s, size_t n)
{
	if (c->outlen + n > OUT_BYTES) {
		c->closing = 2;
		return;
	}
	if (c->outlen + n > c->outcap) {
		c->outcap = (c->outlen + n) * 2;
		if (c->outcap > OUT_BYTES)
			c->outcap = OUT_BYTES;
		c->out = realloc(c->out, c->outcap);
		if (!c->out)
			exit(1);
	}
	memcpy(c->out + c->outlen, s, n);
	c->outlen += n;
}

static void broadcast(const char *line, size_t n)
{
	for (int i = 0; i < NCLIENTS; i++) {
		if (clients[i].fd > 0 && clients[i].sse)
			client_send(&clients[i], line, n);
	}
}

static void forget_oldest(void)
{
	struct past *p = &past[oldest];

	past_bytes -= strlen(p->line);
	if (p->row && p->row->id == p->id)
		p->row->line = p->line;
	else
		free(p->line);
	oldest = (oldest + 1) % PAST_MAX;
	npast--;
}

/* What the lines have in common. In a line that is kept, the byte n stands for
 * the nth of these, as kernel/kallsyms.c does it with the names of the kernel:
 * JSON has no byte below a space. A longer one stands before one that it begins
 * with.
 */
static const char *const words[] = {
	"data: {\"t\":\"begin\",\"id\":",
	"data: {\"t\":\"end\",\"id\":",
	"data: {\"t\":\"dns\",\"ts\":",
	",\"ts\":",
	",\"dir\":\"out\",\"proto\":\"tcp\",\"src\":null,\"sport\":null,\"dst\":\"",
	",\"dir\":\"out\",\"proto\":\"udp\",\"src\":\"",
	",\"dir\":\"lan\",\"proto\":\"tcp\",\"src\":\"",
	",\"dir\":\"lan\",\"proto\":\"udp\",\"src\":\"",
	"\",\"sport\":",
	",\"dst\":\"",
	"\",\"dport\":",
	",\"proc\":",
	",\"pid\":",
	",\"unit\":",
	".service\"",
	",\"if\":null,\"if_lan\":null,\"mac\":null,\"device\":null,\"inbound\":null,\"machine\":null",
	",\"if\":\"",
	"\",\"if_lan\":true,\"mac\":\"",
	"\",\"inbound\":null,\"machine\":",
	",\"out\":",
	",\"rule\":\"",
	",\"name\":",
	",\"proxy\":false,\"relay\":false,\"resolver\":false,\"src_geo\":null,\"dst_geo\":",
	",\"proxy\":true,\"relay\":false,\"resolver\":false,\"src_geo\":null,\"dst_geo\":",
	"{\"org\":\"",
	"\",\"asn\":\"AS",
	"\",\"cc\":\"",
	",\"rcode\":0,\"ips\":[\"",
	"null",
	"\"}}\n\n",
	"}\n\n",
};

static_assert(ARRAY_SIZE(words) < ' ', "JSON may have the byte itself");

static size_t word_at(const char *s)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(words); i++)
		if (*s == *words[i] && !strncmp(s, words[i], strlen(words[i])))
			return i + 1;
	return 0;
}

static void pack_line(char *line)
{
	const char *from = line;
	size_t word;

	while (*from) {
		word = word_at(from);
		if (word) {
			*line++ = (char)word;
			from += strlen(words[word - 1]);
		} else {
			*line++ = *from++;
		}
	}
	*line = '\0';
}

static void client_send_packed(struct client *c, const char *line)
{
	const char *word;
	size_t n;

	while (*line) {
		for (n = 0; (unsigned char)line[n] >= ' '; n++)
			;
		client_send(c, line, n);
		line += n;
		if (!*line)
			break;
		word = words[*line++ - 1];
		client_send(c, word, strlen(word));
	}
}

/* line: packed, and not the caller's any more */
static void remember_event(char *line, struct row *row)
{
	struct past *p;

	if (!line)
		exit(1);
	past_bytes += strlen(line);
	while (npast == PAST_MAX || (npast && past_bytes > PAST_BYTES))
		forget_oldest();
	p = &past[(oldest + npast++) % PAST_MAX];
	p->line = line;
	p->row = row;
	p->id = row ? row->id : 0;
}

static void send_event(struct js *j, struct row *row)
{
	char text[sizeof(j->b) + 16];
	int n;

	if (j->cut)
		return;
	n = snprintf(text, sizeof(text), "data: %s}\n\n", j->b);
	broadcast(text, (size_t)n);
	pack_line(text);
	remember_event(strdup(text), row);
}

/* ---- the fields ---- */
static void jbegin(struct js *j, const char *type)
{
	jraw(j, "{\"t\":\"%s\"", type);
}

static void jtext(struct js *j, const char *key, const char *s)
{
	jraw(j, ",\"%s\":", key);
	jstr(j, s);
}

static void jnum(struct js *j, const char *key, bool known, unsigned int n)
{
	if (known)
		jraw(j, ",\"%s\":%u", key, n);
	else
		jraw(j, ",\"%s\":null", key);
}

static void jbool(struct js *j, const char *key, bool v)
{
	jraw(j, ",\"%s\":%s", key, v ? "true" : "false");
}

static void jnow(struct js *j)
{
	jraw(j, ",\"ts\":%.3f", now_s());
}

static void jaddr(struct js *j, const char *key, const struct addr *a)
{
	static const struct addr none4 = { 4, { 0 } }, none6 = { 6, { 0 } };
	char buf[INET6_ADDRSTRLEN];

	jtext(j, key,
	      addr_eq(a, &none4) || addr_eq(a, &none6) ? NULL :
							 addr_str(a, buf));
}

static struct mmdb geo;

static void jgeo(struct js *j, const char *key, const struct addr *a)
{
	char org[80], asn[16], cc[8];
	size_t rec = mm_lookup(&geo, a);

	if (!rec) {
		jraw(j, ",\"%s\":null", key);
		return;
	}
	mm_str(&geo, mm_get(&geo, rec, "as_name"), org, sizeof(org));
	mm_str(&geo, mm_get(&geo, rec, "asn"), asn, sizeof(asn));
	mm_str(&geo, mm_get(&geo, rec, "country_code"), cc, sizeof(cc));
	jraw(j, ",\"%s\":{\"org\":", key);
	jstr(j, org);
	jraw(j, ",\"asn\":");
	jstr(j, asn);
	jraw(j, ",\"cc\":");
	jstr(j, cc);
	jraw(j, "}");
}

static const char *proto_name(int proto, char *buf, size_t n)
{
	switch (proto) {
	case IPPROTO_TCP:
		return "tcp";
	case IPPROTO_UDP:
		return "udp";
	case IPPROTO_ICMP:
		return "icmp";
	case IPPROTO_ICMPV6:
		return "icmpv6";
	case IPPROTO_IGMP:
		return "igmp";
	case IPPROTO_SCTP:
		return "sctp";
	case IPPROTO_DCCP:
		return "dccp";
	case IPPROTO_GRE:
		return "gre";
	case IPPROTO_UDPLITE:
		return "udplite";
	default:
		snprintf(buf, n, "ip/%d", proto);
		return buf;
	}
}

static void client_close(struct client *c)
{
	close(c->fd);
	free(c->out);
	memset(c, 0, sizeof(*c));
}

static void http_reply(struct client *c, const char *status, const char *type,
		       const char *body, size_t n)
{
	static const char policy[] =
		"Content-Security-Policy: default-src 'none'; "
		"script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
		"font-src data:; img-src data:; connect-src 'self'; "
		"base-uri 'none'; form-action 'none'; "
		"frame-ancestors 'none'\r\n"
		"X-Content-Type-Options: nosniff\r\n"
		"Referrer-Policy: no-referrer\r\n";
	char h[640];
	int hl;

	hl = snprintf(h, sizeof(h),
		      "HTTP/1.1 %s\r\n"
		      "Content-Type: %s\r\n"
		      "Content-Length: %zu\r\n"
		      "Cache-Control: no-store\r\n"
		      "Connection: close\r\n"
		      "%s\r\n",
		      status, type, n, policy);
	if (hl < 0 || hl >= (int)sizeof(h)) {
		c->closing = 2;
		return;
	}
	client_send(c, h, (size_t)hl);
	client_send(c, body, n);
	c->closing = 1;
}

static const char *header(const char *request, const char *name)
{
	const char *v = strcasestr(request, name);

	if (!v)
		return NULL;
	v += strlen(name);
	while (*v == ' ')
		v++;
	return v;
}

static bool same_site(const char *request)
{
	const char *site = header(request, "\r\nSec-Fetch-Site:");

	return !site || !strncasecmp(site, "same-origin", 11) ||
	       !strncasecmp(site, "none", 4);
}

/* ---- what is shown ---- */
struct listener {
	uint32_t pid, sockets;
	struct program program;
};

/* A process, or a device by its number: inbound is what that came through, empty
 * if it is on an interface. ifindex: what came in, from a device or for a process,
 * did so there; lan: that is one of the configuration's.
 */
struct who {
	uint32_t pid, ifindex;
	bool lan;
	uint64_t device;
	char inbound[INBOUND_NAME];
	struct program program;
};

static const char monitor_page[] = {
#embed "monitor.html"
};

static struct ring_buffer *ring;
static int notes = -1, host_flows = -1, lan_flows = -1;
static struct record_maps maps;
static int stats = -1, relay_stats = -1;
static struct tab by_cookie, by_flow, udp_socks, listeners, listening;
static uint32_t next_id = 1;

/* The name that the rule went by: one with must if the rule has it, otherwise
 * the one asked for last.
 */
static bool find_name(const struct domain_key *key, uint32_t rule,
		      struct asked *a)
{
	__u64 must = rule < RULE_MAX ? conf->routes[rule].match & conf->must :
				       0;
	struct asked with_must;
	struct known_domain known;
	uint32_t flushed, zero = 0, at;

	if (bpf_map_lookup_elem(maps.flushes, &zero, &flushed) ||
	    !published(maps.domains, key, &known) || known.flushed != flushed ||
	    !record_read(&maps, key, known.last, a))
		return false;
	if (domain_bits(conf, a->name) & must)
		return true;
	for (at = must ? known.must : 0;
	     at && record_read(&maps, key, at - 1, &with_must);
	     at = with_must.next) {
		if (domain_bits(conf, with_must.name) & must) {
			*a = with_must;
			break;
		}
	}
	return true;
}

/* What the address stands for to who connects: the programs in the kernel look
 * in the same places in the same order.
 */
static const char *name_of(const struct flow_event *s)
{
	struct domain_key key = { .ip = s->key.daddr, .who = s->process };
	bool device = s->key.ifindex || s->flags & EVENT_DEVICE;
	static struct asked a;

	key.kind = device ? ASKED_BY_LAN : ASKED_BY_PROCESS;

	if (s->key.ifindex)
		memcpy(&key.who, s->mac.a, sizeof(s->mac.a));
	if (key.who && find_name(&key, s->rule, &a))
		return a.name;
	key.kind = ASKED_BY_PROGRAM;
	if (device || !s->program.proc[0] ||
	    bpf_map_lookup_elem(maps.programs, &s->program, &key.who))
		return NULL;
	return find_name(&key, s->rule, &a) ? a.name : NULL;
}

static struct addr addr_of(const struct ip *ip)
{
	return addr_v6(ip);
}

static bool has_ports(int proto)
{
	return proto == IPPROTO_TCP || proto == IPPROTO_UDP ||
	       proto == IPPROTO_SCTP || proto == IPPROTO_DCCP ||
	       proto == IPPROTO_UDPLITE;
}

/* Who is at this host's end, or which device. */
static void jwho(struct js *j, enum dir side, const struct who *w,
		 const struct addr *src)
{
	bool mac = w->device && DEVICE_IS_MAC(w->device);
	char dev[IF_NAMESIZE] = "";
	bool lan = side == DIR_LAN;

	/* one that has gone since has no name */
	if (w->ifindex)
		if_indextoname(w->ifindex, dev);
	jtext(j, "proc", lan ? NULL : w->program.proc);
	jnum(j, "pid", !lan && w->pid, w->pid);
	jtext(j, "unit", lan ? NULL : service_of(w->program.cgroup));
	jtext(j, "if", dev);
	if (dev[0])
		jbool(j, "if_lan", w->lan);
	else
		jtext(j, "if_lan", NULL);
	jtext(j, "mac", mac ? device_str(w->device) : NULL);
	jtext(j, "device", w->device ? device_str(w->device) : NULL);
	jtext(j, "inbound", w->inbound);
	jtext(j, "machine", w->lan ? machine_of(src) : NULL);
}

static void count(struct tab *t, const void *key, int by)
{
	int *n = tab_get(t, key);

	if (!n && by > 0)
		n = tab_put(t, key);
	if (!n)
		return;
	*n += by;
	if (*n <= 0)
		tab_del(t, key);
}

static void tell_end(uint32_t id)
{
	struct js j = { .n = 0 };

	jbegin(&j, "end");
	jnum(&j, "id", true, id);
	jnow(&j);
	send_event(&j, NULL);
}

static void end_row(struct tab *t, const void *key)
{
	struct row *r = tab_get(t, key);

	if (!r)
		return;
	if (!r->silent)
		tell_end(r->id);
	if (t == &by_flow && r->cookie)
		count(&udp_socks, &r->cookie, -1);
	free(r->line);
	memset(r, 0, sizeof(*r));
	tab_del(t, key);
}

/* A TCP connection of this host is its socket; anything else is the flow. */
static struct row *begin_row(const struct flow_event *s, enum dir dir)
{
	bool socket = s->key.proto == IPPROTO_TCP && dir != DIR_LAN;
	struct tab *t = socket ? &by_cookie : &by_flow;
	const void *key = socket ? (const void *)&s->cookie :
				   (const void *)&s->key;
	struct flow_key old;
	struct row *r;
	int victim;

	end_row(t, key);
	victim = tab_victim(t);
	if (victim >= 0) {
		memcpy(&old, tab_key(t, (unsigned int)victim), t->ks);
		end_row(t, &old);
	}
	r = tab_put(t, key);
	r->id = next_id++;
	r->cookie = s->cookie;
	r->dir = (uint8_t)dir;
	r->proto = s->key.proto;
	if (!socket && s->cookie)
		count(&udp_socks, &s->cookie, 1);
	return r;
}

static void end_socket(uint64_t cookie)
{
	struct flow_key key;

	end_row(&by_cookie, &cookie);
	if (!tab_get(&udp_socks, &cookie))
		return;
	for (unsigned int i = 0; i < by_flow.cap; i++) {
		if (!by_flow.used[i] ||
		    ((struct row *)tab_val(&by_flow, i))->cookie != cookie)
			continue;
		memcpy(&key, tab_key(&by_flow, i), sizeof(key));
		end_row(&by_flow, &key);
	}
}

/* a rule of the dns section lets it pass as it is */
static bool resolver(const struct flow_event *s)
{
	for (int i = 0; i < conf->ndns; i++) {
		if (conf->dns[i].out == DNS_PASS && conf->dns[i].match &&
		    (s->bits & conf->dns[i].match) == conf->dns[i].match)
			return true;
	}
	return false;
}

/* What a device sends that came through an inbound goes out from a socket of this
 * host, which ends as those do: only here is it the device's.
 */
static void send_begin(const struct flow_event *s, enum dir dir,
		       const struct who *who)
{
	bool device = s->flags & EVENT_DEVICE, in = dir == DIR_IN;
	struct addr src = device ? addr_v6(s->origin.addr) :
				   addr_of(&s->key.saddr);
	struct addr dst = addr_of(&s->key.daddr);
	__be16 sport = device ? s->origin.port : s->key.sport;
	bool ports = has_ports(s->key.proto);
	struct row *row = !in && s->out >= OUT_MAX ? NULL : begin_row(s, dir);
	uint32_t id = row ? row->id : next_id++;
	struct js j = { .n = 0 };
	char proto[16];

	jbegin(&j, "begin");
	jnum(&j, "id", true, id);
	jnow(&j);
	dir = device ? DIR_LAN : dir;
	jtext(&j, "dir", dir_name[dir]);
	jtext(&j, "proto", proto_name(s->key.proto, proto, sizeof(proto)));
	jaddr(&j, "src", &src);
	jnum(&j, "sport", ports && sport, ntohs(sport));
	jaddr(&j, "dst", &dst);
	jnum(&j, "dport", ports, ntohs(s->key.dport));
	jwho(&j, dir, who, &src);
	jnum(&j, "out", !in, s->out);
	jtext(&j, "rule",
	      !in && s->rule < conf->nroutes ? conf->route_text[s->rule] :
					       NULL);
	jtext(&j, "name", in ? NULL : name_of(s));
	jbool(&j, "proxy", s->flags & EVENT_PROXY);
	jbool(&j, "relay", s->flags & EVENT_FORCED);
	jbool(&j, "resolver", !in && resolver(s));
	jgeo(&j, "src_geo", &src);
	jgeo(&j, "dst_geo", &dst);
	send_event(&j, row);
	/* it is refused */
	if (!row)
		tell_end(id);
}

static struct who who_of(const struct flow_event *s)
{
	struct who who = { .ifindex = s->key.ifindex, .lan = s->key.ifindex };

	if (s->flags & EVENT_DEVICE) {
		who.device = s->process;
		memcpy(who.inbound, s->origin.inbound, INBOUND_NAME - 1);
	} else if (who.ifindex) {
		memcpy(&who.device, s->mac.a, sizeof(s->mac.a));
	} else {
		who.pid = s->pid;
		who.program = s->program;
	}
	return who;
}

/* The kernel gives a connection to the socket bound to its address before one
 * bound to any, and one for IPv4 before one for both.
 */
static const struct listener *listener_of(const struct flow_key *key)
{
	struct endpoint at = { .ip = key->daddr, .port = key->dport };
	const struct listener *l = tab_get(&listeners, &at);

	if (!l && addr_of(&key->daddr).fam == 4) {
		at.ip = (struct ip){ { 0, 0, htonl(0xffff), 0 } };
		l = tab_get(&listeners, &at);
	}
	if (!l) {
		at.ip = (struct ip){};
		l = tab_get(&listeners, &at);
	}
	return l;
}

static void begin_listening(const struct flow_event *s)
{
	struct endpoint at = { .ip = s->key.daddr, .port = s->key.dport };
	struct listener *l = tab_get(&listeners, &at);

	if (tab_get(&listening, &s->cookie))
		return;
	*(struct endpoint *)tab_put(&listening, &s->cookie) = at;
	if (!l)
		l = tab_put(&listeners, &at);
	l->sockets++;
	l->pid = s->pid;
	l->program = s->program;
}

static void end_listening(uint64_t cookie)
{
	const struct endpoint *at = tab_get(&listening, &cookie);
	struct listener *l = at ? tab_get(&listeners, at) : NULL;

	if (l && !--l->sockets)
		tab_del(&listeners, at);
	tab_del(&listening, &cookie);
}

static void inbound(const struct flow_event *s)
{
	const struct listener *l;
	struct who who = who_of(s);

	if (s->key.proto == IPPROTO_TCP) {
		l = listener_of(&s->key);
		memset(&who, 0, sizeof(who));
		if (l) {
			who.pid = l->pid;
			who.program = l->program;
		}
	}
	/* what comes to a socket that serves a device came for that device */
	if (!(s->flags & EVENT_DEVICE)) {
		who.ifindex = s->ifindex;
		who.lan = s->flags & EVENT_FROM_LAN;
	}
	send_begin(s, DIR_IN, &who);
}

static int on_event(void *ctx, void *data, size_t size)
{
	struct flow_event copy, *s = &copy;
	struct who who;

	(void)ctx;
	if (size < sizeof(copy))
		return 0;
	memcpy(&copy, data, sizeof(copy));
	if (!(copy.flags & EVENT_DEVICE))
		copy.program.proc[PROC_NAME - 1] = '\0';
	who = who_of(s);
	switch (s->what) {
	case EVENT_HOST:
		send_begin(s, DIR_OUT, &who);
		break;
	case EVENT_LAN:
		send_begin(s, DIR_LAN, &who);
		break;
	case EVENT_INBOUND:
		inbound(s);
		break;
	case EVENT_CLOSED:
		if (s->cookie) {
			end_listening(s->cookie);
			end_socket(s->cookie);
		} else {
			end_row(&by_flow, &s->key);
		}
		break;
	case EVENT_LISTEN:
		begin_listening(s);
		break;
	default:
		break;
	}
	return 0;
}

/* An answer of the relay. */
static void on_note(struct dns_note *n)
{
	struct addr client = addr_of(&n->client), first = addr_of(&n->ips[0]);
	struct who who = { .ifindex = n->query.ifindex,
			   .lan = n->query.ifindex };
	bool lan = from_device(&n->query);
	struct js j = { .n = 0 };
	char buf[INET6_ADDRSTRLEN];
	struct addr ip;

	n->name[sizeof(n->name) - 1] = '\0';
	if (n->nips > DNS_NOTE_IPS)
		n->nips = DNS_NOTE_IPS;
	if (lan)
		who.device = n->query.noted.source;
	if (n->query.device) {
		memcpy(who.inbound, n->query.origin.inbound, INBOUND_NAME - 1);
		client = addr_v6(n->query.origin.addr);
	} else if (!lan) {
		who.pid = PROCESS_PID(n->query.noted.source);
		who.program = n->query.program;
		who.program.proc[PROC_NAME - 1] = '\0';
	}
	jbegin(&j, "dns");
	jnow(&j);
	jtext(&j, "dir", dir_name[lan ? DIR_LAN : DIR_OUT]);
	jaddr(&j, "src", &client);
	jwho(&j, lan ? DIR_LAN : DIR_OUT, &who, &client);
	jtext(&j, "name", n->name[0] ? n->name : ".");
	jnum(&j, "qtype", true, n->qtype);
	jnum(&j, "rcode", true, n->rcode);
	jraw(&j, ",\"ips\":[");
	for (int i = 0; i < n->nips; i++) {
		ip = addr_of(&n->ips[i]);
		jraw(&j, i ? "," : "");
		jstr(&j, addr_str(&ip, buf));
	}
	jraw(&j, "]");
	jgeo(&j, "geo", &first);
	jnum(&j, "out", true, n->out);
	jbool(&j, "cached", n->cached);
	send_event(&j, NULL);
}

/* the line that began the row */
static const char *line_of(const struct row *r)
{
	const struct past *p;

	if (r->line)
		return r->line;
	for (int i = npast; i-- > 0;) {
		p = &past[(oldest + i) % PAST_MAX];
		if (p->row == r && p->id == r->id)
			return p->line;
	}
	return NULL;
}

static void fall_silent(struct row *r)
{
	tell_end(r->id);
	r->silent = true;
}

/* It begins again, as it did then but for its number. */
static void go_on(struct row *r)
{
	const char *was = line_of(r);
	char *line;

	if (!was)
		return;
	/* the first byte stands for all that is before the number */
	if (asprintf(&line, "%c%u%s", *was, next_id,
		     was + 1 + strspn(was + 1, "0123456789")) < 0)
		exit(1);
	free(r->line);
	r->line = NULL;
	r->id = next_id++;
	r->silent = false;
	for (int i = 0; i < NCLIENTS; i++) {
		if (clients[i].fd > 0 && clients[i].sse)
			client_send_packed(&clients[i], line);
	}
	remember_event(line, r);
}

/* A flow without a socket of its own is over when the kernel says so: it is
 * gone from the table, both ends have finished, or it has been silent for as
 * long as the kernel takes to start it anew (UDP). One of a LAN host that the
 * daemon has marked as silent is told as over, and begins again if it goes on.
 */
static void expire(void)
{
	struct flow_key key, back;
	struct timespec t;
	struct flow f;
	struct row *r;
	uint32_t bits;
	bool over;

	clock_gettime(CLOCK_MONOTONIC, &t);
	for (unsigned int i = 0; i < by_flow.cap; i++) {
		if (!by_flow.used[i])
			continue;
		r = tab_val(&by_flow, i);
		memcpy(&key, tab_key(&by_flow, i), sizeof(key));
		back = key;
		if (r->dir == DIR_IN) {
			back.saddr = key.daddr;
			back.daddr = key.saddr;
			back.sport = key.dport;
			back.dport = key.sport;
		}
		over = !noted_read(r->dir == DIR_LAN ? lan_flows : host_flows,
				   &back, &f);
		bits = over ? 0 : NOTED_BITS(f.noted.state);
		over = over || (r->dir == DIR_IN) != (f.kind == FLOW_INBOUND) ||
		       (bits & FLOW_OVER) == FLOW_OVER ||
		       (r->proto == IPPROTO_UDP &&
			(int32_t)((uint32_t)t.tv_sec -
				  NOTED_SEEN(f.noted.state)) > UDP_IDLE);
		if (over)
			end_row(&by_flow, &key);
		else if (bits & FLOW_SILENT && !r->silent)
			fall_silent(r);
		else if (!(bits & FLOW_SILENT) && r->silent)
			go_on(r);
	}
}

/* what never got here since this process began */
static __u64 lost, lost_before;

static __u64 lost_ever(void)
{
	return stats_read(stats, relay_stats, STAT_EVENT_LOST) +
	       stats_read(stats, relay_stats, STAT_ANSWER_LOST);
}

static size_t lost_line(char *line, size_t size)
{
	return (size_t)snprintf(
		line, size, "data: {\"t\":\"lost\",\"ts\":%.3f,\"n\":%llu}\n\n",
		now_s(), lost);
}

static void tell_lost(void)
{
	__u64 n = lost_ever() - lost_before;
	char line[96];

	if (n == lost)
		return;
	lost = n;
	broadcast(line, lost_line(line, sizeof(line)));
}

static void run_periodic(void)
{
	static double last_expire, last_geo;
	double t = now_s();

	if (t - last_expire > 2) {
		last_expire = t;
		expire();
		tell_lost();
	}
	if (conf->geoip[0] && t - last_geo > 60) {
		last_geo = t;
		mm_open(&geo, conf->geoip);
	}
}

/* ---- the page ---- */
static void listen_address(char *buf, size_t n)
{
	char ip[INET6_ADDRSTRLEN];
	struct addr a = addr_of(&conf->monitor.ip);

	snprintf(buf, n, a.fam == 4 ? "%s:%u" : "[%s]:%u", addr_str(&a, ip),
		 ntohs(conf->monitor.port));
}

/* A page of another site cannot name this one as its host. */
static bool host_allowed(const char *request)
{
	const char *host = header(request, "\r\nHost:");
	char want[2][64];
	size_t len;

	if (!host)
		return false;
	len = strcspn(host, "\r\n");
	listen_address(want[0], sizeof(want[0]));
	snprintf(want[1], sizeof(want[1]), "localhost:%u",
		 ntohs(conf->monitor.port));
	for (int i = 0; i < 2; i++) {
		if (strlen(want[i]) == len && !strncmp(host, want[i], len))
			return true;
	}
	return false;
}

static void send_open(struct client *c, const struct tab *t)
{
	const struct row *r;

	for (unsigned int i = 0; i < t->cap; i++) {
		r = tab_val(t, i);
		if (t->used[i] && r->line && !r->silent)
			client_send_packed(c, r->line);
	}
}

static void send_hello(struct client *c)
{
	char host[64] = "";
	struct js j = { .n = 0 };

	gethostname(host, sizeof(host) - 1);
	jraw(&j, "data: ");
	jbegin(&j, "hello");
	jnum(&j, "v", true, VERSION_OF_EVENTS);
	jtext(&j, "version", VERSION);
	jtext(&j, "host", host);
	jraw(&j, ",\"outs\":{");
	for (int i = 0; i < conf->nouts; i++) {
		if (!conf->outs[i].name[0])
			continue;
		jraw(&j, "\"%d\":{\"name\":", i);
		jstr(&j, conf->outs[i].name);
		jraw(&j, ",\"type\":\"%s\"},",
		     conf->outs[i].port ? "proxy" : "direct");
	}
	jraw(&j, "\"%d\":{\"name\":\"reject\",\"type\":\"reject\"}}}\n\n",
	     OUT_REJECT);
	client_send(c, j.b, j.n);
}

static void sse_start(struct client *c)
{
	static const char head[] = "HTTP/1.1 200 OK\r\n"
				   "Content-Type: text/event-stream\r\n"
				   "Cache-Control: no-store\r\n"
				   "Connection: close\r\n\r\n";
	char now[96];

	client_send(c, head, sizeof(head) - 1);
	send_hello(c);
	send_open(c, &by_cookie);
	send_open(c, &by_flow);
	for (int i = 0; i < npast; i++)
		client_send_packed(c, past[(oldest + i) % PAST_MAX].line);
	if (lost)
		client_send(c, now, lost_line(now, sizeof(now)));
	c->sse = 1;
}

static void http_page(struct client *c)
{
	http_reply(c, "200 OK", "text/html; charset=utf-8", monitor_page,
		   sizeof(monitor_page));
}

static void http_request(struct client *c)
{
	if (!host_allowed(c->in) || !same_site(c->in))
		http_reply(c, "403 Forbidden", "text/plain", "", 0);
	else if (!strncmp(c->in, "GET / ", 6))
		http_page(c);
	else if (!strncmp(c->in, "GET /events ", 12))
		sse_start(c);
	else
		http_reply(c, "404 Not Found", "text/plain", "", 0);
}

static struct pollfd client_pollfd(const struct client *c)
{
	return (struct pollfd){
		.fd = c->fd > 0 ? c->fd : -1,
		.events = POLLIN | (c->outlen ? POLLOUT : 0),
	};
}

static void client_accept(int ls)
{
	int fd = accept4(ls, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

	if (fd < 0)
		return;
	for (int i = 0; i < NCLIENTS; i++) {
		if (clients[i].fd > 0)
			continue;
		memset(&clients[i], 0, sizeof(clients[i]));
		clients[i].fd = fd;
		clients[i].since = now_s();
		return;
	}
	close(fd);
}

static bool client_read(struct client *c)
{
	size_t room = sizeof(c->in) - 1 - c->inlen;
	ssize_t n = recv(c->fd, c->in + c->inlen, room, 0);

	if (n == 0 || (n < 0 && errno != EAGAIN))
		return false;
	if (n < 0 || c->sse || c->closing)
		return true;
	c->inlen += (size_t)n;
	c->in[c->inlen] = 0;
	if (strstr(c->in, "\r\n\r\n"))
		http_request(c);
	else if (c->inlen >= sizeof(c->in) - 1)
		return false;
	return true;
}

static bool client_write(struct client *c)
{
	ssize_t n;

	if (!c->outlen)
		return true;
	n = send(c->fd, c->out, c->outlen, MSG_NOSIGNAL);
	if (n < 0)
		return errno == EAGAIN;
	memmove(c->out, c->out + n, c->outlen - (size_t)n);
	c->outlen -= (size_t)n;
	if (!c->outlen) {
		free(c->out);
		c->out = NULL;
		c->outcap = 0;
	}
	return true;
}

static bool client_alive(struct client *c, const struct pollfd *pf)
{
	int readable = pf->fd == c->fd &&
		       pf->revents & (POLLIN | POLLHUP | POLLERR);

	if (readable && !client_read(c))
		return false;
	if (c->closing == 2 || (!c->sse && now_s() - c->since > 10))
		return false;
	if (!client_write(c))
		return false;
	return !c->closing || c->outlen;
}

static int http_listen(void)
{
	const struct ip *ip = &conf->monitor.ip;
	struct sockaddr_in6 a6 = { .sin6_family = AF_INET6,
				   .sin6_port = conf->monitor.port };
	struct sockaddr_in a4 = { .sin_family = AF_INET,
				  .sin_port = conf->monitor.port,
				  .sin_addr.s_addr = ip->a[3] };
	bool v4 = addr_of(ip).fam == 4;
	int fd = socket(v4 ? AF_INET : AF_INET6,
			SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	int one = 1;

	memcpy(&a6.sin6_addr, ip, sizeof(a6.sin6_addr));
	if (fd < 0 ||
	    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) ||
	    bind(fd, v4 ? (struct sockaddr *)&a4 : (struct sockaddr *)&a6,
		 v4 ? sizeof(a4) : sizeof(a6)) ||
	    listen(fd, 16))
		return -1;
	return fd;
}

/* ---- the child ---- */
static int read_only(const char *name)
{
	LIBBPF_OPTS(bpf_obj_get_opts, opts, .file_flags = BPF_F_RDONLY);
	char path[128];
	int fd;

	snprintf(path, sizeof(path), PIN_DIR "/%s", name);
	fd = bpf_obj_get_opts(path, &opts);
	if (fd < 0)
		die("%s: %s", path, strerror(errno));
	return fd;
}

static void allow(int ruleset, const char *path, __u64 access)
{
	struct landlock_path_beneath_attr rule = {
		.allowed_access = access,
		.parent_fd = open(path, O_PATH | O_CLOEXEC),
	};

	if (rule.parent_fd < 0)
		return;
	if (syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH,
		    &rule, 0))
		die("landlock: %s: %s", path, strerror(errno));
	close(rule.parent_fd);
}

/* The message bus does whatever root asks it to, starting services included, and
 * asks for no capability.
 */
static void become_user(void)
{
	const struct passwd *pw = getpwuid(conf->monitor_uid);

	if (!pw)
		die("no user %u", conf->monitor_uid);
	if (setgroups(0, NULL) ||
	    setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) ||
	    setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid))
		die("cannot become " MONITOR_USER ": %s", strerror(errno));
	endpwent();
	/* another user means that it is asked for anew */
	prctl(PR_SET_PDEATHSIG, SIGKILL);
}

/* From here on: no capability, no new socket to the network, and of the file
 * system only the message bus, which names the containers, the names of the
 * cgroups, and the directory of the address database to read.
 */
static void confine(void)
{
	struct __user_cap_header_struct hdr = { _LINUX_CAPABILITY_VERSION_3,
						0 };
	struct __user_cap_data_struct none[2] = {};
	struct landlock_ruleset_attr attr = {
		.handled_access_fs = (LANDLOCK_ACCESS_FS_RESOLVE_UNIX << 1) - 1,
		.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP |
				      LANDLOCK_ACCESS_NET_CONNECT_TCP |
				      LANDLOCK_ACCESS_NET_BIND_UDP |
				      LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP,
		.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET |
			  LANDLOCK_SCOPE_SIGNAL,
	};
	__u64 read = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
	char dir[sizeof(conf->geoip)], *slash;
	int ruleset;

	ruleset = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr),
			       0);
	if (ruleset < 0)
		die("landlock: %s", strerror(errno));
	allow(ruleset, "/run/dbus", read | LANDLOCK_ACCESS_FS_RESOLVE_UNIX);
	allow(ruleset, CGROUP, LANDLOCK_ACCESS_FS_READ_DIR);
	snprintf(dir, sizeof(dir), "%s", conf->geoip);
	slash = strrchr(dir, '/');
	if (slash && slash > dir) {
		*slash = '\0';
		allow(ruleset, dir, read);
	}
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
	    syscall(SYS_landlock_restrict_self, ruleset, 0) ||
	    syscall(SYS_capset, &hdr, none))
		die("%s", strerror(errno));
	close(ruleset);
}

/* The descriptors of the monitor. */
enum { RING_FD = 3, NOTES_FD, NEXT_FD };

/* Keeps the ring, which is seen, and the way to the parent; what the parent had
 * mapped and open is gone before anything is read.
 */
static void leave_parent(int seen, int parent, void (*release)(void))
{
	sigset_t unblocked;

	sigemptyset(&unblocked);
	sigprocmask(SIG_SETMASK, &unblocked, NULL);
	seen = fcntl(seen, F_DUPFD, 5);
	parent = fcntl(parent, F_DUPFD, 5);
	release();
	malloc_trim(0);
	if (dup2(seen, RING_FD) < 0 || dup2(parent, NOTES_FD) < 0 ||
	    syscall(SYS_close_range, NEXT_FD, ~0U, 0))
		die("%s", strerror(errno));
	notes = NOTES_FD;
}

static void open_maps(void)
{
	host_flows = read_only("host_flows");
	lan_flows = read_only("lan_flows");
	maps.domains = read_only("config/domains");
	maps.records = read_only("records");
	maps.strings = read_only("strings");
	maps.programs = read_only("programs");
	maps.flushes = read_only("flushes");
	stats = read_only("stats");
	relay_stats = read_only("relay_stats");
	lost_before = lost_ever();
}

static void init_tables(void)
{
	tab_init(&by_cookie, 8192, sizeof(uint64_t), sizeof(struct row));
	tab_init(&by_flow, 8192, sizeof(struct flow_key), sizeof(struct row));
	tab_init(&udp_socks, 8192, sizeof(uint64_t), sizeof(int));
	tab_init(&listeners, 1024, sizeof(struct endpoint),
		 sizeof(struct listener));
	tab_init(&listening, 4096, sizeof(uint64_t), sizeof(struct endpoint));
	tab_init(&services, 1024, sizeof(uint64_t), sizeof(struct service));
}

/* Everything that needs more than the process may do once it is confined. The
 * socket that listens.
 */
static int start_listening(void)
{
	char at[64];
	int fd;

	ring = ring_buffer__new(RING_FD, on_event, NULL, NULL);
	fd = http_listen();
	if (!ring || fd < 0)
		die("%s", strerror(errno));
	become_user();
	if (conf->geoip[0]) {
		mm_open(&geo, conf->geoip);
		if (!geo.p)
			pr_warn("failed to open %s: %s, GeoIP data unavailable",
				conf->geoip, strerror(errno));
	}
	confine();
	listen_address(at, sizeof(at));
	pr_info("listening on http://%s", at);
	return fd;
}

static void take_notes(void)
{
	struct dns_note note;

	while (recv(notes, &note, sizeof(note), MSG_DONTWAIT) == sizeof(note)) {
		ring_buffer__consume(ring);
		on_note(&note);
	}
}

static void serve(int seen, int parent, void (*release)(void))
{
	struct pollfd pf[3 + NCLIENTS] = {};
	int ls;

	leave_parent(seen, parent, release);
	open_maps();
	init_tables();
	ls = start_listening();
	pf[0] = (struct pollfd){ ring_buffer__epoll_fd(ring), POLLIN, 0 };
	pf[1] = (struct pollfd){ notes, POLLIN, 0 };
	pf[2] = (struct pollfd){ ls, POLLIN, 0 };
	for (;;) {
		for (int i = 0; i < NCLIENTS; i++)
			pf[3 + i] = client_pollfd(&clients[i]);
		if (poll(pf, 3 + NCLIENTS, has_watchers() ? WATCHED_MS : 1000) <
			    0 &&
		    errno != EINTR)
			die("%s", strerror(errno));
		ring_buffer__consume(ring);
		take_notes();
		if (pf[1].revents & (POLLHUP | POLLERR))
			_exit(0);
		if (pf[2].revents & POLLIN)
			client_accept(ls);
		run_periodic();
		for (int i = 0; i < NCLIENTS; i++) {
			if (clients[i].fd > 0 &&
			    !client_alive(&clients[i], &pf[3 + i]))
				client_close(&clients[i]);
		}
	}
}

/* The parent keeps one end of a socket that the relay writes its answers to. */
bool monitor_start(struct child *c, int seen, void (*release)(void))
{
	int pair[2];
	pid_t pid;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK,
		       0, pair))
		return false;
	pid = child_fork(c);
	if (!pid) {
		close(pair[0]);
		serve(seen, pair[1], release);
	}
	close(pair[1]);
	if (pid < 0) {
		close(pair[0]);
		return false;
	}
	answers_notes(pair[0]);
	return true;
}
