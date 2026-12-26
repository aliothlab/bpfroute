// SPDX-License-Identifier: GPL-2.0-or-later
#define pr_fmt(fmt) "origin: " fmt
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include "conf.h"
#include "log.h"
#include "neigh.h"
#include "origin.h"

struct origin origin_of(const struct sockaddr_in6 *peer, const char *inbound)
{
	struct origin o = { .port = peer->sin6_port };

	memcpy(o.addr, &peer->sin6_addr, sizeof(o.addr));
	if (!conf.origin)
		return o;
	neigh_get(peer, o.mac);
	strcpy(o.inbound, inbound);
	return o;
}

bool origin_declare(int fd, const struct origin *o)
{
	if (!conf.origin ||
	    !setsockopt(fd, SOL_BPFROUTE, BPFROUTE_ORIGIN, o, sizeof(*o)))
		return true;
	pr_warn_ratelimited("not taken: %s", strerror(errno));
	return false;
}
