// SPDX-License-Identifier: GPL-2.0-or-later
/* resolve NAME ADDRESS...: the addresses of each name, a line each as hosts(5) has
 * it, and ADDRESS first if it is still among them.
 *
 * Which resolvers a network has is known to netd alone. The C library of the phone
 * asks it, one that is linked in does not. So this is a program of its own, the only
 * one that is linked when it runs. It ends with 0 only if all were found.
 */
#define pr_fmt(...) "names: " __VA_ARGS__
#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include "lib/log.h"

static bool resolve(const char *name, const char *now)
{
	const struct addrinfo hints = { .ai_family = AF_UNSPEC,
					.ai_socktype = SOCK_STREAM };
	struct addrinfo *found, *a;
	char text[INET6_ADDRSTRLEN];
	int pass, err = getaddrinfo(name, NULL, &hints, &found);

	if (err) {
		pr_warn("failed to resolve server %s: %s", name,
			gai_strerror(err));
		return false;
	}
	for (pass = 0; pass < 2; pass++)
		for (a = found; a; a = a->ai_next)
			if (!getnameinfo(a->ai_addr, a->ai_addrlen, text,
					 sizeof(text), NULL, 0,
					 NI_NUMERICHOST) &&
			    !strcmp(text, now) == !pass)
				printf("%s %s\n", text, name);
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
