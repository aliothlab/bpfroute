// SPDX-License-Identifier: GPL-2.0-or-later
/* Addresses of this host in the map of the programs, see addrs.h. */
#define pr_fmt(...) "net: " __VA_ARGS__
#include <string.h>
#include "addrs.h"
#include "address.h"
#include "map.h"
#include "publish.h"
#include "lib/array.h"
#include "lib/log.h"

/* keys of the map */
static struct ip *published;
static size_t npublished;

static bool is_published(const struct ip *ip)
{
	size_t i;

	for (i = 0; i < npublished; i++)
		if (!memcmp(&published[i], ip, sizeof(*ip)))
			return true;
	return false;
}

static bool is_present(const struct netstate *now, const struct ip *ip)
{
	const struct net_addr *a = now->addrs;
	size_t i;

	for (i = 0; i < now->naddrs; i++, a++)
		if (!memcmp(&a->ip, ip, sizeof(*ip)) ||
		    !memcmp(&a->broadcast, ip, sizeof(*ip)))
			return true;
	return false;
}

static bool add_address(const struct ip *ip)
{
	const __u8 one = 1;

	if (is_zero(ip) || is_published(ip))
		return true;
	if (npublished == ADDRS_MAX) {
		pr_ratelimited(
			LOG_WARNING,
			"more than %d local addresses, ignoring the rest",
			ADDRS_MAX);
		return true;
	}
	if (!map_set(skel->maps.local_addrs, ip, &one))
		return false;
	*array_push(published, npublished) = *ip;
	return true;
}

bool addrs_publish(const struct netstate *now)
{
	bool ok = true;
	size_t i = 0;

	while (i < npublished) {
		if (is_present(now, &published[i])) {
			i++;
			continue;
		}
		unpublish(bpf_map__fd(skel->maps.local_addrs), &published[i]);
		published[i] = published[--npublished];
	}
	for (i = 0; i < now->naddrs; i++) {
		ok &= add_address(&now->addrs[i].ip);
		ok &= add_address(&now->addrs[i].broadcast);
	}
	return ok;
}
