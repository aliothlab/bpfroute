// SPDX-License-Identifier: GPL-2.0-or-later
/* From Android 17 on, what has not been allowed the local network by its user
 * gets no packet there: should_block_local_network_packets() in
 * bpf/progs/netd.c. The client is no app that could be asked for, and the
 * server may well be there, or another machine of the user by its public IPv6
 * address, which is of the same prefix.
 *
 * The system has a table of exceptions, for an app that has found a device by a
 * dialog of the system. An entry of only the user number, all else left open by
 * its length, stands for every interface and address, and none that the system
 * writes or removes is this one. The system empties the table when it starts,
 * before it has any network: so this is said again whenever the network
 * changes.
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
	__u32 prefixlen; /* of what follows, in bits */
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
		pr_warn("a server in the local network may not be reached: %s",
			strerror(errno));
	if (fd >= 0)
		close(fd);
}
