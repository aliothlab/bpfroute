// SPDX-License-Identifier: GPL-2.0-or-later
/* What the servers and the clients of shadowsocks are told: each of the two is a
 * service of its own, and gets a configuration that has no more in it than it
 * needs. systemd hands them these files, which only root may read, when it starts
 * them; one whose file is not there it does not start. A service ends when its
 * file is another one, and is then started with that: so a file that would say
 * the same stays as it is, and what goes through the service goes on.
 */
#define _GNU_SOURCE
#define pr_fmt(fmt) "shadowsocks: " fmt
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include "daemon.h"

#define SERVER_CONF RUN_DIR "/server.conf"
#define CLIENT_CONF RUN_DIR "/client.conf"

static void put_address(FILE *f, const char *what, const struct endpoint *e)
{
	fprintf(f, is_v4(&e->ip) ? "%s = %s:%u\n" : "%s = [%s]:%u\n", what,
		ip_str(&e->ip), ntohs(e->port));
}

static void put_key(FILE *f, const char *path)
{
	char key[KEY_TEXT + 1];
	const char *why;

	if (!conf_read_key(path, key, &why))
		die("%s: %s", path, why);
	fprintf(f, "key = %s\n}\n", key);
	explicit_bzero(key, sizeof(key));
}

static void put_servers(FILE *f)
{
	const struct conf_in *in;

	fprintf(f, "origin = yes\n");
	for (in = conf.ins; in < conf.ins + conf.nins; in++) {
		fprintf(f, "server %s {\n", in->name.s);
		if (is_zero(&in->listen.ip))
			fprintf(f, "listen = %u\n", ntohs(in->listen.port));
		else
			put_address(f, "listen", &in->listen);
		put_key(f, in->key);
	}
}

static void put_clients(FILE *f)
{
	const struct conf_out *o;

	for (o = conf.outs; o < conf.outs + conf.nouts; o++) {
		if (!o->shadowsocks)
			continue;
		fprintf(f, "client %.*s {\nport = %u\n", OUT_NAME, o->name,
			o->port);
		put_address(f, "server", &o->server);
		put_key(f, o->key);
	}
}

/* Whether the file says this, after its own first line. */
static bool says(const char *path, const char *text, size_t size)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	char *had = malloc(size + 64), *from;
	ssize_t n = -1;
	bool same;

	if (!had)
		die("out of memory");
	if (fd >= 0) {
		n = read(fd, had, size + 64);
		close(fd);
	}
	from = n > 0 ? memchr(had, '\n', n) : NULL;
	same = from && had + n - ++from == (ssize_t)size &&
	       !memcmp(from, text, size);
	explicit_bzero(had, size + 64);
	free(had);
	return same;
}

/* The number of the file stands in it: a service that was given an older one
 * sees that by the one that is there. No two files here ever have the same.
 */
static void exchange(const char *path, const char *text, size_t size)
{
	struct stat st;
	int fd;

	unlink(RUN_DIR "/new");
	fd = open(RUN_DIR "/new", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
		  0600);
	if (fd < 0 || fstat(fd, &st) ||
	    dprintf(fd, "file = %llu\n", (unsigned long long)st.st_ino) < 0 ||
	    write(fd, text, size) != (ssize_t)size || close(fd) ||
	    rename(RUN_DIR "/new", path))
		die("%s: %s", path, strerror(errno));
}

static void tell(const char *path, void (*put)(FILE *f))
{
	char *text = NULL;
	size_t size = 0;
	FILE *f = open_memstream(&text, &size);

	if (!f)
		die("out of memory");
	/* another version of the program is another program to run */
	fprintf(f, "# " VERSION "\n");
	put(f);
	if (fclose(f))
		die("out of memory");
	if (!says(path, text, size)) {
		exchange(path, text, size);
		pr_info("%s written", path);
	}
	explicit_bzero(text, size);
	free(text);
}

void shadowsocks_tell(void)
{
	if (conf.server_uid)
		tell(SERVER_CONF, put_servers);
	else
		unlink(SERVER_CONF);
	if (conf.client_uid)
		tell(CLIENT_CONF, put_clients);
	else
		unlink(CLIENT_CONF);
}

void shadowsocks_stop(void)
{
	unlink(SERVER_CONF);
	unlink(CLIENT_CONF);
}
