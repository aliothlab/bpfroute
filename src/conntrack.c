// SPDX-License-Identifier: GPL-2.0-or-later
/* Connection tracking entries of the kernel, see conntrack.h. */
#define pr_fmt(...) "net: " __VA_ARGS__
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/errno.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include "address.h"
#include "conntrack.h"
#include "nl.h"
#include "lib/log.h"

/* exists if the kernel tracks connections */
#define TRACKING "/proc/sys/net/netfilter/nf_conntrack_max"

static void put_tuple(struct nl_req *req, const struct flow_key *key)
{
	bool v4 = is_v4(&key->saddr);
	size_t tuple = nl_nest(req, CTA_TUPLE_ORIG), part;

	part = nl_nest(req, CTA_TUPLE_IP);
	if (v4) {
		nl_put(req, CTA_IP_V4_SRC, &key->saddr.a[3], 4);
		nl_put(req, CTA_IP_V4_DST, &key->daddr.a[3], 4);
	} else {
		nl_put(req, CTA_IP_V6_SRC, &key->saddr, sizeof(key->saddr));
		nl_put(req, CTA_IP_V6_DST, &key->daddr, sizeof(key->daddr));
	}
	nl_nest_end(req, part);
	part = nl_nest(req, CTA_TUPLE_PROTO);
	nl_put(req, CTA_PROTO_NUM, &key->proto, sizeof(key->proto));
	nl_put(req, CTA_PROTO_SRC_PORT, &key->sport, sizeof(key->sport));
	nl_put(req, CTA_PROTO_DST_PORT, &key->dport, sizeof(key->dport));
	nl_nest_end(req, part);
	nl_nest_end(req, tuple);
}

void conntrack_forget(const struct flow_key *key)
{
	struct nl_req req = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(req.nf)),
		       .nlmsg_type = NFNL_SUBSYS_CTNETLINK << 8 |
				     IPCTNL_MSG_CT_DELETE },
		.nf = { .nfgen_family = is_v4(&key->saddr) ? AF_INET : AF_INET6,
			.version = NFNETLINK_V0 },
	};
	int err;

	/* the request would load the module */
	if (access(TRACKING, F_OK))
		return;
	put_tuple(&req, key);
	err = nl_request(NETLINK_NETFILTER, &req.h);
	if (err && err != ENOENT)
		pr_ratelimited(LOG_WARNING,
			       "failed to delete connection tracking entry: %s",
			       strerror(err));
}
