// SPDX-License-Identifier: GPL-2.0-or-later
/* shadowsocks probe: sends a single request through the client code. Reads
 * ADDRESS PORT KEY from stdin, prints the duration in milliseconds, and exits
 * with a value of enum trial in trial.h. It is part of the client program,
 * which contains the required code. All other commands are those of src/ss.
 */
#include "trial.h"
#define main shadowsocks_main
#include "../src/ss/main.c"
#undef main
#include <poll.h>
#include <time.h>
#include <arpa/inet.h>
#include "proto.h"

/* Responds with headers only. Also used by the connectivity check of Android,
 * see config_captive_portal_http_url in NetworkStack.
 */
#define HOST "connectivitycheck.gstatic.com"
#define REQUEST                                     \
	"GET /generate_204 HTTP/1.1\r\nHost: " HOST \
	"\r\nConnection: close\r\n\r\n"
#define CONNECT_MS 3000
#define ANSWER_MS 5500

static long long now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000ll + t.tv_nsec / 1000000;
}

static bool wait_for(int fd, short events, long long until)
{
	long long left = until - now_ms();

	return left > 0 &&
	       poll(&(struct pollfd){ fd, events, 0 }, 1, left) == 1;
}

/* returns -1 on failure or timeout */
static int reach(const struct sockaddr_in6 *to)
{
	int fd =
		socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	int err = 0;
	socklen_t len = sizeof(err);

	if (fd < 0)
		return -1;
	if (connect(fd, (const void *)to, sizeof(*to)) &&
	    (errno != EINPROGRESS ||
	     !wait_for(fd, POLLOUT, now_ms() + CONNECT_MS) ||
	     getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) || err)) {
		close(fd);
		return -1;
	}
	return fd;
}

/* Read exactly size bytes. Returns false on failure. */
static bool read_all(int fd, __u8 *in, size_t size, long long until)
{
	size_t got = 0;
	ssize_t n;

	while (got < size) {
		if (!wait_for(fd, POLLIN, until))
			return false;
		n = recv(fd, in + got, size - got, 0);
		if (n <= 0)
			return false;
		got += n;
	}
	return true;
}

/* The response header can only be created with the key. */
static bool answered(int fd, const struct key *key)
{
	struct target target = { .name = HOST, .addr.sin6_port = htons(80) };
	__u8 out[REQUEST_MAX + sizeof(REQUEST)], in[RESPONSE_FIRST];
	const long long until = now_ms() + ANSWER_MS;
	struct iovec request = { (void *)REQUEST, strlen(REQUEST) };
	struct aead there, back;
	size_t len, next;

	len = request_make(key, &there, &target, request, out);
	/* fits into the send buffer of a new connection */
	if (!len || send(fd, out, len, MSG_NOSIGNAL) != (ssize_t)len)
		return false;
	return read_all(fd, in, sizeof(in), until) &&
	       response_first(key, out, &back, in, &next).reason ==
		       REFUSAL_NONE;
}

static int probe_server(void)
{
	char line[256], address[64], port[8], text[64];
	struct sockaddr_in6 to = { .sin6_family = AF_INET6 };
	const long long began = now_ms();
	struct in_addr v4;
	struct key key;
	int fd;

	prctl(PR_SET_DUMPABLE, 0);
	crypto_init();
	if (!fgets(line, sizeof(line), stdin) ||
	    sscanf(line, "%63s %7s %63s", address, port, text) != 3 ||
	    !key_set(&key, text, strlen(text)))
		die("probe: expected ADDRESS PORT KEY");
	explicit_bzero(line, sizeof(line));
	explicit_bzero(text, sizeof(text));
	if (inet_pton(AF_INET, address, &v4) == 1) {
		to.sin6_addr.s6_addr32[2] = htonl(0xffff);
		to.sin6_addr.s6_addr32[3] = v4.s_addr;
	} else if (inet_pton(AF_INET6, address, &to.sin6_addr) != 1) {
		die("probe: %s: invalid address", address);
	}
	to.sin6_port = htons(atoi(port));
	fd = reach(&to);
	if (fd < 0)
		return TRIAL_UNREACHABLE;
	if (!answered(fd, &key))
		return TRIAL_SILENT;
	printf("%lld\n", now_ms() - began);
	return TRIAL_OK;
}

int main(int argc, char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "probe"))
		return probe_server();
	return shadowsocks_main(argc, argv);
}
