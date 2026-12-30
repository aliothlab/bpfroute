// SPDX-License-Identifier: GPL-2.0-or-later
/* Since Android 17, apps need a permission to access the local network, and
 * packets without it are dropped: should_block_local_network_packets() in
 * bpf/progs/netd.c. This applies to the client as well, although it is not an
 * app that could request the permission. The server may be in the local
 * network, or may have a public IPv6 address with the same prefix.
 *
 * Android has a map of exceptions, which it uses for devices selected in a
 * system dialog. An entry with a prefix that only covers the UID allows all
 * interfaces and addresses, and does not conflict with entries of the system.
 * The system clears the map when it starts, before there is a network, so the
 * entry is written again whenever the network changes.
 */
#define pr_fmt(...) "local: " __VA_ARGS__
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <linux/bpf.h>
#include <linux/in6.h>
#include <bpf/bpf.h>
#include "local.h"
#include "lib/log.h"

#define ALLOWED \
	"/sys/fs/bpf/netd_shared/map_netd_local_net_uid_host_allowlist_map"

/* LocalNetUidHostAllowlistKey of bpf/progs/netd.h */
struct allowed {
	__u32 prefixlen; /* of the following fields, in bits */
	__u32 uid;
	__u32 ifindex;
	struct in6_addr remote;
};

void local_allow(__u32 uid)
{
	const struct allowed key = { .prefixlen = 8 * sizeof(key.uid),
				     .uid = uid };
	const bool yes = true;
	int fd = bpf_obj_get(ALLOWED);

	if (fd < 0 && errno == ENOENT)
		return;
	if (fd < 0 || bpf_map_update_elem(fd, &key, &yes, BPF_ANY))
		pr_warn("a server in the local network may be unreachable: %s",
			strerror(errno));
	if (fd >= 0)
		close(fd);
}
