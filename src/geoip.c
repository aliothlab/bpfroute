// SPDX-License-Identifier: GPL-2.0-or-later
/* GeoIP database in the MaxMind DB format, version 2.0. */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include "address.h"
#include "geoip.h"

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

static size_t mm_lookup(const struct mmdb *m, const struct ip *ip)
{
	unsigned int bits = m->v6 ? 128 : 32, right;
	struct ip key = { { ip->a[3] } };
	const uint8_t *b = (const uint8_t *)&key;
	uint32_t node = 0;
	size_t at;

	if (!m->p || (!is_v4(ip) && !m->v6))
		return 0;
	if (m->v6) {
		key = *ip;
		/* IPv4 addresses are stored as ::/96 */
		if (is_v4(ip))
			key.a[2] = 0;
	}
	for (unsigned int i = 0; i < bits && node < m->nodes; i++) {
		right = (unsigned int)b[i / 8] >> (7 - i % 8) & 1;
		node = mm_child(m, node, right);
	}
	at = m->tree + node - m->nodes;
	return node > m->nodes && at < m->n ? at : 0;
}

static struct mmdb db;

bool geoip_open(const char *path)
{
	mm_open(&db, path);
	return db.p;
}

bool geoip_find(const struct ip *ip, struct geo *g)
{
	size_t at = mm_lookup(&db, ip);

	if (!at)
		return false;
	mm_str(&db, mm_get(&db, at, "as_name"), g->org, sizeof(g->org));
	mm_str(&db, mm_get(&db, at, "asn"), g->asn, sizeof(g->asn));
	mm_str(&db, mm_get(&db, at, "country_code"), g->cc, sizeof(g->cc));
	return true;
}
