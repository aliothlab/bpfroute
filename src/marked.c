// SPDX-License-Identifier: GPL-2.0-or-later
/* Sockets that use the mark of a path, see marked.h. */
#define pr_fmt(...) "net: " __VA_ARGS__
#include <errno.h>
#include <string.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <linux/inet_diag.h>
#include <linux/sock_diag.h>
#include "conf.h"
#include "marked.h"
#include "nl.h"

struct doomed {
	int protocol;
	int closed;
};

static void on_socket(void *ctx, struct nlmsghdr *h)
{
	const struct inet_diag_msg *m = NLMSG_DATA(h);
	struct doomed *d = ctx;

	d->closed += !nl_close_socket(m->idiag_family, d->protocol, &m->id);
}

void marked_close(const struct path *e)
{
	static const int families[] = { AF_INET, AF_INET6 };
	static const int protocols[] = { IPPROTO_TCP, IPPROTO_UDP };
	struct {
		struct nlmsghdr h;
		struct inet_diag_req_v2 r;
		struct rtattr a;
		struct inet_diag_bc_op op;
		struct inet_diag_markcond cond;
	} req = {
		.h = { .nlmsg_len = sizeof(req),
		       .nlmsg_type = SOCK_DIAG_BY_FAMILY },
		/* sockets in TIME_WAIT do not send */
		.r = { .idiag_states = ~(1U << TCP_TIME_WAIT) },
		.a = { .rta_len = RTA_LENGTH(sizeof(req.op) + sizeof(req.cond)),
		       .rta_type = INET_DIAG_REQ_BYTECODE },
		.op = { .code = INET_DIAG_BC_MARK_COND,
			.yes = sizeof(req.op) + sizeof(req.cond),
			.no = sizeof(req.op) + sizeof(req.cond) + 4 },
		.cond = { .mark = e->mark, .mask = ~0U },
	};
	struct doomed d = {};
	unsigned int i;

	for (i = 0; i < 4; i++) {
		req.r.sdiag_family = families[i / 2];
		d.protocol = protocols[i % 2];
		req.r.sdiag_protocol = d.protocol;
		if (!nl_walk(NETLINK_SOCK_DIAG, &req.h,
			     &(struct nl_walker){ NULL, on_socket, &d }))
			outbound_log(LOG_WARNING, e->name,
				     "failed to list sockets: %s",
				     strerror(errno));
	}
	if (d.closed)
		outbound_log(LOG_INFO, e->name, "closed %d connection%s",
			     d.closed, d.closed == 1 ? "" : "s");
}
