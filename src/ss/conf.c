// SPDX-License-Identifier: GPL-2.0-or-later
/* Format of the configuration:
 *
 * origin = yes
 * log-level = info
 * server NAME {
 *     listen = PORT | ADDRESS:PORT    (repeatable)
 *     key = BASE64
 * }
 * client NAME {
 *     port = PORT
 *     server = ADDRESS:PORT
 *     name = NAME
 *     resolver = ADDRESS:PORT         (one to four, requires name)
 *     outbound = NAME
 *     key = BASE64
 * }
 * With a name there are up to four resolvers, and an address of zeros is one that
 * is to be asked for, or, without any, that the daemon will tell. outbound: what
 * they are asked through.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "conf.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/strscpy.h"

struct conf conf;

static const char *path;
static int line;

/* Exit with an error message, prefixed with the file and line. */
static void __noreturn __printf(1, 2) bad(const char *fmt, ...)
{
	char text[512];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	die("config: %s:%d: %s", path, line, text);
}

static void *grow(void *p, int n, size_t size)
{
	p = realloc(p, (n + 1) * size);
	if (!p)
		die("config: out of memory");
	memset((char *)p + n * size, 0, size);
	return p;
}

/* Names may contain any characters, as in the configuration of bpfroute. */
static void name_set(char out[NAME], const char *s)
{
	size_t i, n = strlen(s);

	if (!n || n >= NAME)
		bad("names must have 1 to %d characters", NAME - 1);
	for (i = 0; i < n; i++)
		if ((unsigned char)s[i] <= ' ' || s[i] == 0x7f)
			bad("names must not contain spaces");
	strscpy(out, s, NAME);
}

static uint16_t port_get(const char *s)
{
	unsigned long n;
	char *end;

	n = strtoul(s, &end, 10);
	if (!isdigit((unsigned char)*s) || *end || !n || n > 65535)
		bad("'%s' is not a port", s);
	return n;
}

static void address_get(char *s, struct sockaddr_in6 *a)
{
	char *colon = strrchr(s, ':');
	struct in_addr v4;

	*a = (struct sockaddr_in6){ .sin6_family = AF_INET6 };
	if (!colon)
		bad("expected ADDRESS:PORT");
	*colon = 0;
	a->sin6_port = htons(port_get(colon + 1));
	if (*s == '[' && colon[-1] == ']') {
		colon[-1] = 0;
		if (inet_pton(AF_INET6, s + 1, &a->sin6_addr) == 1)
			return;
	} else if (inet_pton(AF_INET, s, &v4) == 1) {
		a->sin6_addr.s6_addr[10] = 0xff;
		a->sin6_addr.s6_addr[11] = 0xff;
		memcpy(a->sin6_addr.s6_addr + 12, &v4, 4);
		return;
	}
	bad("not an address, expected 192.0.2.1:8443 or [2001:db8::1]:8443");
}

/* The key is never included in error messages. */
static void key_get(struct key *k, const char *s)
{
	if (!key_set(k, s, strlen(s)))
		bad("not a key, create one with: openssl rand -base64 32");
}

static void server_line(struct server *s, const char *key, char *value)
{
	struct listening *p;

	if (!strcmp(key, "listen")) {
		s->listen = grow(s->listen, s->nlisten, sizeof(*s->listen));
		p = &s->listen[s->nlisten++];
		if (strchr(value, ':')) {
			address_get(value, &p->at);
		} else {
			p->at.sin6_family = AF_INET6;
			p->at.sin6_port = htons(port_get(value));
			p->both = true;
		}
	} else if (!strcmp(key, "key")) {
		if (s->has_key)
			bad("duplicate 'key'");
		key_get(&s->key, value);
		s->has_key = true;
	} else {
		bad("unknown '%s', expected listen, key", key);
	}
}

static void client_line(struct client *c, const char *key, char *value)
{
	if (!strcmp(key, "port")) {
		if (c->port)
			bad("duplicate 'port'");
		c->port = port_get(value);
	} else if (!strcmp(key, "server")) {
		if (c->server.sin6_port)
			bad("duplicate 'server'");
		address_get(value, &c->server);
	} else if (!strcmp(key, "name")) {
		if (*c->host)
			bad("duplicate 'name'");
		if (!name_good(value))
			bad("not a domain name");
		strscpy(c->host, value, sizeof(c->host));
	} else if (!strcmp(key, "outbound")) {
		if (*c->resolvers.outbound)
			bad("duplicate 'outbound'");
		if (strlen(value) >= OUT_NAME)
			bad("name too long");
		strscpy(c->resolvers.outbound, value,
			sizeof(c->resolvers.outbound));
	} else if (!strcmp(key, "resolver")) {
		if (c->resolvers.n == RESOLVERS_MAX)
			bad("more than %d resolvers", RESOLVERS_MAX);
		address_get(value, &c->resolvers.at[c->resolvers.n++]);
	} else if (!strcmp(key, "key")) {
		if (c->has_key)
			bad("duplicate 'key'");
		key_get(&c->key, value);
		c->has_key = true;
	} else {
		bad("unknown '%s', expected port, server, name, resolver, outbound, key",
		    key);
	}
}

static void server_end(const struct server *s)
{
	int i;

	if (!s->nlisten || !s->has_key)
		bad("server '%s' requires listen and key", s->name);
	for (i = 0; i < conf.nservers - 1; i++)
		if (!strcmp(conf.servers[i].name, s->name))
			bad("duplicate server '%s'", s->name);
}

static void client_end(const struct client *c)
{
	int i;

	if (!c->port || !c->server.sin6_port || !c->has_key)
		bad("client '%s' requires port, server and key", c->name);
	if (!*c->host && c->resolvers.n)
		bad("client '%s' has resolvers but no name", c->name);
	if (!*c->host && IN6_IS_ADDR_UNSPECIFIED(&c->server.sin6_addr))
		bad("client '%s' requires the address or the name of its server",
		    c->name);
	for (i = 0; i < conf.nclients - 1; i++)
		if (!strcmp(conf.clients[i].name, c->name))
			bad("duplicate client '%s'", c->name);
}

static char *trim(char *s)
{
	size_t n;

	s += strspn(s, " \t");
	n = strlen(s);
	while (n && isspace((unsigned char)s[n - 1]))
		s[--n] = 0;
	return s;
}

static void level_set(const char *s)
{
	int i;

	for (i = 0; log_levels[i] && strcmp(log_levels[i], s); i++)
		;
	if (!log_levels[i])
		bad("log-level must be err, warning, notice, info or debug");
	log_set_level(LOG_ERR + i);
}

/* block that the current line belongs to */
enum block { TOP, SERVER, CLIENT };

/* Terminate the first word of a line and return the rest. */
static char *split_word(char *s)
{
	s += strcspn(s, " \t");
	if (*s)
		*s++ = 0;
	return trim(s);
}

static enum block block_begin(const char *kind, const char *name)
{
	struct server *server;
	struct client *client;

	if (!strcmp(kind, "server")) {
		conf.servers = grow(conf.servers, conf.nservers,
				    sizeof(*conf.servers));
		server = &conf.servers[conf.nservers++];
		name_set(server->name, name);
		server->limits = grow(NULL, 0, sizeof(*server->limits));
		return SERVER;
	}
	if (!strcmp(kind, "client")) {
		conf.clients = grow(conf.clients, conf.nclients,
				    sizeof(*conf.clients));
		client = &conf.clients[conf.nclients++];
		name_set(client->name, name);
		client->limits = grow(NULL, 0, sizeof(*client->limits));
		return CLIENT;
	}
	bad("expected server NAME { or client NAME {");
}

static void block_end(enum block in)
{
	if (in == SERVER)
		server_end(&conf.servers[conf.nservers - 1]);
	else
		client_end(&conf.clients[conf.nclients - 1]);
}

static void top_line(const char *key, const char *value)
{
	if (!strcmp(key, "origin")) {
		if (strcmp(value, "yes") && strcmp(value, "no"))
			bad("origin must be yes or no");
		conf.origin = !strcmp(value, "yes");
	} else if (!strcmp(key, "log-level")) {
		level_set(value);
	} else {
		bad("unknown '%s', expected origin, log-level, server, client",
		    key);
	}
}

static void setting(enum block in, char *s)
{
	char *value = strchr(s, '=');

	if (!value)
		bad("expected KEY = VALUE");
	*value++ = 0;
	s = trim(s);
	value = trim(value);
	if (!*value)
		bad("missing value for '%s'", s);
	switch (in) {
	case SERVER:
		server_line(&conf.servers[conf.nservers - 1], s, value);
		break;
	case CLIENT:
		client_line(&conf.clients[conf.nclients - 1], s, value);
		break;
	case TOP:
	default:
		top_line(s, value);
		break;
	}
}

void conf_read(const char *file)
{
	enum block in = TOP;
	char buf[1024], *s;
	size_t n;
	FILE *f;

	path = file;
	line = 0;
	f = strcmp(file, "-") ? fopen(file, "re") : stdin;
	if (!f)
		die("config: %s: %s", file, strerror(errno));
	while (fgets(buf, sizeof(buf), f)) {
		line++;
		n = strlen(buf);
		if (n == sizeof(buf) - 1 && buf[n - 1] != '\n')
			bad("line too long");
		*strchrnul(buf, '#') = 0;
		s = trim(buf);
		if (!*s)
			continue;
		n = strlen(s);
		if (in != TOP && !strcmp(s, "}")) {
			block_end(in);
			in = TOP;
		} else if (in == TOP && s[n - 1] == '{') {
			s[n - 1] = 0;
			in = block_begin(s, split_word(s));
		} else {
			setting(in, s);
		}
	}
	OPENSSL_cleanse(buf, sizeof(buf));
	if (ferror(f))
		die("config: %s: %s", file, strerror(errno));
	fclose(f);
	if (in != TOP)
		bad("missing '}' at the end of the file");
}
