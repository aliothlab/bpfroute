/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CONF_H
#define CONF_H

#include "dns.h"
#include "lib/log.h"
#include "proto.h"

#define NAME 32

/* Rate limits of the messages about a server or client. */
struct limits {
	struct ratelimit refused[REFUSAL_MAX];
	struct ratelimit authenticated;
	struct ratelimit connect;
	struct ratelimit spoof;
};

/* both: accept IPv4 as well, which :: alone does not */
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

/* host: domain name of the server, or empty. server: address currently in use.
 */
struct client {
	char name[NAME];
	uint16_t port;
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

/* Log a message about a server or client, like netdev_info() in the kernel. */
#define server_log(level, s, ...) \
	log_object(level, "server ", (s)->name, __VA_ARGS__)
#define client_log(level, c, ...) \
	log_object(level, "client ", (c)->name, __VA_ARGS__)
#define server_log_ratelimited(limit, level, s, ...) \
	log_object_ratelimited(limit, level, "server ", (s)->name, __VA_ARGS__)
#define client_log_ratelimited(limit, level, c, ...) \
	log_object_ratelimited(limit, level, "client ", (c)->name, __VA_ARGS__)

/* Exits on errors. */
void conf_read(const char *path);

#endif
