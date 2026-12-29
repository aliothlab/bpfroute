// SPDX-License-Identifier: GPL-2.0-or-later
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include "conf.h"
#include "lib/log.h"
#include "lib/strscpy.h"
#include "neigh.h"
#include "origin.h"

struct origin origin_of(const struct sockaddr_in6 *peer, const char *inbound)
{
	struct origin o = { .port = peer->sin6_port };

	memcpy(o.addr, &peer->sin6_addr, sizeof(o.addr));
	if (!conf.origin)
		return o;
	neigh_get(peer, o.mac);
	strscpy(o.inbound, inbound, sizeof(o.inbound));
	return o;
}

static bool declare_option(int fd, int option, const void *value, socklen_t n)
{
	if (!setsockopt(fd, SOL_BPFROUTE, option, value, n))
		return true;
	pr_ratelimited(LOG_WARNING, "failed to declare origin: %s",
		       strerror(errno));
	return false;
}

bool origin_declare(int fd, const struct origin *o)
{
	return !conf.origin ||
	       declare_option(fd, BPFROUTE_ORIGIN, o, sizeof(*o));
}

bool outbound_declare(int fd, const char name[OUT_NAME])
{
	return declare_option(fd, BPFROUTE_OUTBOUND, name, OUT_NAME);
}
