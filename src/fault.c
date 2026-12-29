// SPDX-License-Identifier: GPL-2.0-or-later
/* Why connections of an outbound fail, as far as this host knows: what stat
 * counts as no_proxy and oif_down, without waiting for one. The log and
 * `bpfroute route` say it in the same words.
 */
#include <stdio.h>
#include <bpf/bpf.h>
#include "address.h"
#include "fault.h"
#include "publish.h"
#include "bpf/config.h"

static int outbounds_fd, proxy_socks_fd, exits_fd;

void fault_maps(int outbounds, int proxy_socks, int exits)
{
	outbounds_fd = outbounds;
	proxy_socks_fd = proxy_socks;
	exits_fd = exits;
}

static bool listens(__u32 place)
{
	__u64 cookie;

	return !bpf_map_lookup_elem(proxy_socks_fd, &place, &cookie);
}

bool fault_find(char text[FAULT_TEXT], __u32 out, bool v4, const char *oifname)
{
	bool tcp = listens(out * 2), udp = listens(out * 2 + 1);
	struct outbound o;
	struct exit now;

	if (bpf_map_lookup_elem(outbounds_fd, &out, &o))
		return false;
	if (o.port && !(tcp && udp)) {
		snprintf(text, FAULT_TEXT,
			 "no proxy is listening on %s port %u",
			 tcp ? "UDP" :
			 udp ? "TCP" :
			       "TCP and UDP",
			 o.port);
		return true;
	}
	if (!o.mark || !published(exits_fd, &out, &now))
		return false;
	if (!now.ifindex) {
		snprintf(text, FAULT_TEXT, "%s is down", oifname);
		return true;
	}
	if (is_zero(v4 ? &now.v4 : &now.v6)) {
		snprintf(text, FAULT_TEXT, "%s has no %s address", oifname,
			 v4 ? "IPv4" : "IPv6");
		return true;
	}
	return false;
}
