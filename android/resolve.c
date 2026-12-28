// SPDX-License-Identifier: GPL-2.0-or-later
/* resolve NAME ADDRESS...: the addresses of each name, a line each as hosts(5) has
 * it, and first the one to go to: ADDRESS if it is still among them, but only one
 * that this network has a way to.
 *
 * Which resolvers a network has is known to netd alone. The C library of the phone
 * asks it, one that is linked in does not. So this is a program of its own, the only
 * one that is linked when it runs. It ends with 0 only if all were found.
 */
#define pr_fmt(...) "names: " __VA_ARGS__
#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include "lib/log.h"

static const char *text(const struct addrinfo *a)
{
	static char s[INET6_ADDRSTRLEN];

	return getnameinfo(a->ai_addr, a->ai_addrlen, s, sizeof(s), NULL, 0,
			   NI_NUMERICHOST) ?
		       "" :
		       s;
}

/* Nothing is sent. A server may have an address of IPv6 and the network not. */
static bool way_to(const struct addrinfo *a)
{
	int fd = socket(a->ai_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	bool way = fd >= 0 && !connect(fd, a->ai_addr, a->ai_addrlen);

	if (fd >= 0)
		close(fd);
	return way;
}

static bool resolve(const char *name, const char *now)
{
	const struct addrinfo hints = { .ai_family = AF_UNSPEC,
					.ai_socktype = SOCK_STREAM };
	struct addrinfo *found, *a, *first = NULL;
	int err = getaddrinfo(name, NULL, &hints, &found);

	if (err) {
		pr_warn("failed to resolve server %s: %s", name,
			gai_strerror(err));
		return false;
	}
	for (a = found; a; a = a->ai_next)
		if (way_to(a) && (!first || !strcmp(text(a), now)))
			first = a;
	if (first)
		printf("%s %s\n", text(first), name);
	for (a = found; a; a = a->ai_next)
		if (a != first)
			printf("%s %s\n", text(a), name);
	return true;
}

int main(int argc, char **argv)
{
	bool ok = true;
	int i;

	log_init("bpfroute", false, LOG_INFO);
	for (i = 1; i + 1 < argc; i += 2)
		ok &= resolve(argv[i], argv[i + 1]);
	return !ok;
}
