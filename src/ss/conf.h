/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CONF_H
#define CONF_H

#include "proto.h"

#define NAME 32

struct server {
	char name[NAME];
	struct sockaddr_in6 listen;
	bool has_key;
	struct key key;
};

struct client {
	char name[NAME];
	in_port_t port; /* host byte order */
	struct sockaddr_in6 server;
	bool has_key;
	struct key key;
};

/* file: the number of the file that it was read from, 0 if that is not said */
struct conf {
	unsigned long long file;
	bool origin;
	struct server *servers;
	int nservers;
	struct client *clients;
	int nclients;
};

extern struct conf conf;

/* Ends the program if something is wrong. */
void conf_read(const char *path);

#endif
