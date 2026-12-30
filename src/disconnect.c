// SPDX-License-Identifier: GPL-2.0-or-later
/* Disconnect the clients of the built-in Shadowsocks server at shutdown, see
 * disconnect.h.
 *
 * The daemon and its child processes run until the end of the shutdown, when
 * the network is already down and the peers can no longer be notified.
 */
#include <errno.h>
#include <string.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include "conf.h"
#include "disconnect.h"
#include "nl.h"
#include "value.h"
#include "lib/log.h"

static void on_socket(void *ctx, struct nlmsghdr *h)
{
	const struct inet_diag_msg *m = NLMSG_DATA(h);
	const __u32 *uid = ctx;
	int err;

	if (m->idiag_uid != *uid)
		return;
	err = nl_close_socket(m->idiag_family, IPPROTO_TCP, &m->id);
	if (err && !nl_absent(err, m->idiag_family))
		pr_warn("failed to close connection: %s", strerror(err));
}

static void close_sockets(__u32 uid, __u32 states)
{
	static const int families[] = { AF_INET, AF_INET6 };
	struct {
		struct nlmsghdr h;
		struct inet_diag_req_v2 r;
	} req = {
		.h = { .nlmsg_len = sizeof(req),
		       .nlmsg_type = SOCK_DIAG_BY_FAMILY },
		.r = { .sdiag_protocol = IPPROTO_TCP, .idiag_states = states },
	};
	int i;

	for (i = 0; i < 2; i++) {
		req.r.sdiag_family = families[i];
		if (!nl_walk(NETLINK_SOCK_DIAG, &req.h,
			     &(struct nl_walker){ NULL, on_socket, &uid }))
			die("failed to list sockets: %s", strerror(errno));
	}
}

void disconnect_clients(void)
{
	__u32 uid = user_id(SERVER_USER);

	close_sockets(uid, 1U << TCP_LISTEN);
	/* sockets in TIME_WAIT are already closed */
	close_sockets(uid, ~(1U << TCP_LISTEN | 1U << TCP_TIME_WAIT));
}
