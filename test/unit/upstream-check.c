// SPDX-License-Identifier: GPL-2.0-or-later
/* upstream-check: matching of responses to queries, detection of resolvers that
 * cache, and selection of a resolver when others do not respond.
 */
#include "../../src/upstream.c"
#include "../../src/lib/compiler.h"
#include <stdio.h>
#include <stdlib.h>

static struct conf given;
const struct conf *conf = &given;
static int failed;
static __u8 m[512];

static void check(const char *what, bool ok)
{
	if (!ok) {
		failed++;
		printf("# FAIL %s\n", what);
	}
}

static size_t bytes(size_t at, const void *data, size_t n)
{
	memcpy(m + at, data, n);
	return at + n;
}

/* finish a query with one question, whose labels were written at offset 12 */
static size_t ends(size_t at)
{
	static const __u8 tail[] = { 0, 0, 1, 0, 1 };
	static const __u8 head[] = { 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };

	bytes(0, head, sizeof(head));
	return bytes(at, tail, sizeof(tail));
}

static void test_accepted(void)
{
	struct question q = { .asked = { 0x12, 0x34 },
			      .name = "www.example.com",
			      .type = { 0, 1, 0, 1 } };
	size_t n = ends(bytes(12, "\3www\7example\3com", 16));

	check("query instead of a response", !answers_to(&q, m, n));
	m[2] |= 0x80;
	check("same question and ID", answers_to(&q, m, n));
	m[13] = 'W';
	check("different case", answers_to(&q, m, n));
	m[1]++;
	check("different ID", !answers_to(&q, m, n));
	m[1]--;
	m[14] = 'x';
	check("different name", !answers_to(&q, m, n));
	m[14] = 'w';
	m[n - 3] = 28;
	check("different type", !answers_to(&q, m, n));
	m[n - 3] = 1;
	m[n - 1] = 3;
	check("different class", !answers_to(&q, m, n));
	m[n - 1] = 1;
	m[5] = 0;
	check("no question, no error", !answers_to(&q, m, 12));
	m[3] = 1;
	check("no question, FORMERR", answers_to(&q, m, 12));
	check("shorter than a header", !answers_to(&q, m, 11));
}

static void test_own_caches(void)
{
	static const struct {
		const char *ip;
		bool own;
	} t[] = {
		{ "127.0.0.53", true },
		{ "127.0.0.1", true },
		{ "127.255.255.255", true },
		{ "::1", true },
		{ "126.255.255.255", false },
		{ "128.0.0.0", false },
		{ "192.168.0.1", false },
		{ "1.1.1.1", false },
		{ "::", false },
		{ "::2", false },
		{ "fd00::1", false },
		{ "2606:4700:4700::1111", false },
	};
	struct ip ip;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(t); i++) {
		ip = (struct ip){ .a[2] = MAPPED };
		if (!inet_pton(AF_INET, t[i].ip, &ip.a[3]))
			inet_pton(AF_INET6, t[i].ip, &ip);
		check(t[i].ip, on_this_host(&ip) == t[i].own);
	}
}

/* stub, no BPF program is attached */
int bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags)
{
	(void)fd;
	(void)key;
	(void)value;
	(void)flags;
	return 0;
}

/* A resolver of outbound 0 on its own port. */
static int resolver_at(int at, int type)
{
	struct sockaddr_in a = { .sin_family = AF_INET,
				 .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t len = sizeof(a);
	int fd = socket(AF_INET, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);

	if (fd < 0 || bind(fd, (void *)&a, len) ||
	    getsockname(fd, (void *)&a, &len) ||
	    (type == SOCK_STREAM && listen(fd, 8)))
		abort();
	given.outs[0].dns[at] = (struct endpoint){
		.ip = { .a = { 0, 0, MAPPED, a.sin_addr.s_addr } },
		.port = a.sin_port,
	};
	return fd;
}

static void begin(int resolvers)
{
	given.nouts = 1;
	given.outs[0].ndns = resolvers;
	snprintf(given.outs[0].name, sizeof(given.outs[0].name), "main");
	memset(next, 0, sizeof(next));
	memset(health, 0, sizeof(health));
	unanswered.ms = 200;
}

static int ndone, nanswers;

static void on_done(struct question *q, __u8 *answer, size_t n)
{
	ndone++;
	if (!n)
		return;
	nanswers++;
	check("the response has the ID of the query",
	      answer[0] == 0x12 && answer[1] == 0x34 && q->name[0]);
}

static bool ask(struct question *q, char letter)
{
	size_t n = ends(bytes(12, "\3www\7example\3com", 16));

	m[13] = letter;
	*q = (struct question){ .done = on_done };
	return upstream_ask(q, 0, m, n, n);
}

/* return each query received by this resolver as a response */
static int answer_all(int fd)
{
	struct sockaddr_in from;
	socklen_t len = sizeof(from);
	__u8 got[512];
	ssize_t n;
	int asked = 0;

	while ((n = recvfrom(fd, got, sizeof(got), MSG_DONTWAIT, (void *)&from,
			     &len)) > 0) {
		got[2] |= 0x80;
		sendto(fd, got, n, 0, (void *)&from, len);
		asked++;
	}
	return asked;
}

static void wait_for(int n)
{
	int64_t until;

	loop_tick();
	until = loop_now() + 2000;
	while (ndone < n && loop_now() < until)
		loop_once(100);
	check("every query completes", ndone == n);
}

static void test_silent(void)
{
	struct question q[5];
	int silent, good, i;

	begin(2);
	silent = resolver_at(0, SOCK_DGRAM);
	good = resolver_at(1, SOCK_DGRAM);
	ndone = 0;
	nanswers = 0;
	for (i = 0; i < 4; i++)
		check("asked", ask(&q[i], 'a' + i));
	check("all queries go to the first resolver", answer_all(good) == 0);
	wait_for(4);
	check("no responses", !nanswers);
	check("the first is marked as unresponsive, the second is not",
	      health[0][0].lost && !health[0][1].lost);
	check("query again", ask(&q[4], 'e'));
	check("four concurrent failures switch the resolver once",
	      answer_all(good) == 1);
	wait_for(5);
	check("the second responds", nanswers == 1);
	begin(1);
	health[0][0] = (struct health){ .answered = loop_now(), .lost = true };
	ndone = 0;
	nanswers = 0;
	check("asked", ask(&q[0], 'a'));
	answer_all(silent);
	wait_for(1);
	check("a resolver that responds is no longer marked",
	      nanswers == 1 && !health[0][0].lost);
	unanswered.ms = 50;
	check("asked", ask(&q[0], 'b'));
	loop_once(20);
	health[0][0].answered = loop_now();
	wait_for(2);
	check("nor one that has responded to other queries",
	      nanswers == 1 && !health[0][0].lost);
	close(silent);
	close(good);
}

static void test_closed(void)
{
	struct question q;
	int good;

	begin(2);
	close(resolver_at(0, SOCK_DGRAM));
	good = resolver_at(1, SOCK_DGRAM);
	unanswered.ms = 60000;
	ndone = 0;
	nanswers = 0;
	check("asked", ask(&q, 'a'));
	wait_for(1);
	check("closed port: fails immediately", !nanswers);
	check("query again", ask(&q, 'a'));
	check("the next query goes to the second resolver",
	      answer_all(good) == 1);
	wait_for(2);
	check("and is answered", nanswers == 1);
	close(good);
}

static void test_same(void)
{
	struct question q[SAME_QUESTION + 1];
	int fd, i;

	begin(1);
	fd = resolver_at(0, SOCK_DGRAM);
	ndone = 0;
	nanswers = 0;
	for (i = 0; i < SAME_QUESTION; i++)
		check("asked", ask(&q[i], 'a'));
	check("limit of concurrent identical queries",
	      !ask(&q[SAME_QUESTION], 'a'));
	check("a different query is sent", ask(&q[SAME_QUESTION], 'b'));
	answer_all(fd);
	wait_for(SAME_QUESTION + 1);
	check("all are answered", nanswers == SAME_QUESTION + 1);
	close(fd);
}

/* accept a connection, and return the query received on it as a response */
static bool answer_stream(int fd)
{
	__u8 got[512];
	int client;
	ssize_t n;

	loop_once(100);
	client = accept(fd, NULL, NULL);
	n = client < 0 ? 0 : recv(client, got, sizeof(got), MSG_DONTWAIT);
	if (n < 2 + MESSAGE_HEAD || n != 2 + (got[0] << 8 | got[1]))
		return false;
	got[2 + 2] |= 0x80;
	/* in two parts */
	return send(client, got, 7, 0) == 7 &&
	       (loop_once(100), send(client, got + 7, n - 7, 0) == n - 7) &&
	       !close(client);
}

static void test_tcp(void)
{
	static struct frame frame;
	struct question q = { .done = on_done, .frame = &frame };
	size_t n = ends(bytes(12, "\3www\7example\3com", 16));
	int good;

	begin(2);
	close(resolver_at(0, SOCK_STREAM));
	good = resolver_at(1, SOCK_STREAM);
	unanswered.ms = 2000;
	ndone = 0;
	nanswers = 0;
	memcpy(frame.m, m, n);
	check("asked", upstream_ask(&q, 0, frame.m, n, n));
	loop_once(100);
	check("the second resolver receives the same query",
	      answer_stream(good));
	wait_for(1);
	check("and is answered", nanswers == 1 && frame_length(&frame) == n);
	check("the next query starts with the second resolver",
	      next[0] == 1 && health[0][0].lost);
	frame.m[2] &= 0x7f;
	check("asked", upstream_ask(&q, 0, frame.m, n, n));
	loop_once(100);
	close(accept(good, NULL, NULL));
	wait_for(2);
	check("connection closed without a response: fails", nanswers == 1);
	close(good);
}

static bool report(const char *what)
{
	bool ok = !failed;

	printf("%s %s\n", ok ? "ok" : "not ok", what);
	failed = 0;
	return ok;
}

int main(void)
{
	bool ok = true;

	test_accepted();
	ok &= report("[DNS-30] matching of responses to queries");
	test_own_caches();
	ok &= report("[CACHE-08] resolvers with their own cache");
	if (access("/proc/net/if_inet6", F_OK)) {
		printf("ok # SKIP no IPv6 in the kernel, the relay requires it\n");
		return !ok;
	}
	loop_init();
	upstream_init(-1);
	test_silent();
	test_closed();
	ok &= report("[DNS-26] failover from an unresponsive resolver");
	test_same();
	ok &= report("[DNS-25] at most four concurrent identical queries");
	test_tcp();
	ok &= report("[DNS-27] immediate failover over TCP");
	return !ok;
}
