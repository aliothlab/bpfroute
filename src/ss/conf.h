/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CONF_H
#define CONF_H

#include "dns.h"
#include "lib/log.h"
#include "proto.h"

#define NAME 32

/* What repeats for one server or client, each with a limit of its own. */
struct limits {
	struct ratelimit refused[REFUSAL_MAX];
	struct ratelimit authenticated;
	struct ratelimit connect;
	struct ratelimit spoof;
};

/* both: of IPv6 and of IPv4, which :: alone is not */
struct listening {
	struct sockaddr_in6 at;
	bool both;
};

struct server {
	char name[NAME];
	struct listening *listen;
	int nlisten;
	bool has_key;
	struct key key;
	struct limits *limits;
};

/* host: the name that its server has in the DNS, or empty. server: where it was
 * last connected to.
 */
struct client {
	char name[NAME];
	in_port_t port; /* host byte order */
	struct sockaddr_in6 server;
	char host[NAME_MAX_LEN + 1];
	struct resolvers resolvers;
	struct place *place;
	bool has_key;
	struct key key;
	struct limits *limits;
};

struct conf {
	bool origin;
	struct server *servers;
	int nservers;
	struct client *clients;
	int nclients;
};

extern struct conf conf;

/* A line about a server or a client, like netdev_info() in the kernel. */
#define server_log(level, s, fmt, ...) \
	log_line(level, "server %s: " fmt, (s)->name __VA_OPT__(,) __VA_ARGS__)
#define client_log(level, c, fmt, ...) \
	log_line(level, "client %s: " fmt, (c)->name __VA_OPT__(,) __VA_ARGS__)
#define server_log_ratelimited(limit, level, s, fmt, ...) \
	log_ratelimited(limit, level, "server %s: " fmt,  \
			(s)->name __VA_OPT__(,) __VA_ARGS__)
#define client_log_ratelimited(limit, level, c, fmt, ...) \
	log_ratelimited(limit, level, "client %s: " fmt,  \
			(c)->name __VA_OPT__(,) __VA_ARGS__)

/* Ends the program if something is wrong. */
void conf_read(const char *path);

#endif
