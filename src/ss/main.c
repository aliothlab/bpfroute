// SPDX-License-Identifier: GPL-2.0-or-later
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include "conf.h"
#include "confine.h"
#include "crypto.h"
#include "dns.h"
#include "expect.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/loop.h"
#include "neigh.h"
#include "net.h"
#include "where.h"

static void starter_gone(struct watch *w, uint32_t events)
{
	(void)w;
	(void)events;
	exit(0);
}

/* Read the server addresses from the pipe. Only the last set is used. */
static void servers_moved(struct watch *w, uint32_t events)
{
	size_t n = conf.nclients * sizeof(struct in6_addr);
	struct in6_addr *at;
	bool news = false;
	int i;

	(void)events;
	at = malloc(n);
	if (!at)
		die("-s: out of memory");
	while (read(w->fd, at, n) == (ssize_t)n)
		news = true;
	for (i = 0; news && i < conf.nclients; i++)
		where_told(&conf.clients[i], &at[i]);
	free(at);
}

static void __noreturn show_usage(void)
{
	fputs("usage: shadowsocks -c FILE [-t | -p FD [-r FD] [-s FD] [-e FD]]\n"
	      "       shadowsocks -V\n"
	      "  -c FILE  configuration file, - for standard input\n"
	      "  -t       check the configuration and exit\n"
	      "  -p FD    exit when the process of this pidfd exits\n"
	      "  -r FD    save the latest timestamp of accepted requests in this file of 8\n"
	      "           bytes, and reject older requests after a restart\n"
	      "  -s FD    read the addresses of the servers from this pipe: 16 bytes per\n"
	      "           client, all zeros if the client has to resolve the name\n"
	      "  -e FD    receive announcements of connections from this socket, and reply\n"
	      "           when the server is connected\n"
	      "  -V       print the version\n",
	      stderr);
	exit(2);
}

static void add_name(char *list, size_t size, const char *name)
{
	size_t n = strlen(list);

	snprintf(list + n, size - n, "%s%s", n ? ", " : "", name);
}

static void log_ready(void)
{
	char servers[512] = "", clients[512] = "";
	int i;

	for (i = 0; i < conf.nservers; i++)
		add_name(servers, sizeof(servers), conf.servers[i].name);
	for (i = 0; i < conf.nclients; i++)
		add_name(clients, sizeof(clients), conf.clients[i].name);
	if (conf.nservers)
		pr_info("server ready: %s", servers);
	if (conf.nclients)
		pr_info("client ready: %s", clients);
}

static struct watch parent = { .fd = -1, .ready = starter_gone };
static struct watch servers = { .fd = -1, .ready = servers_moved };

struct options {
	const char *path;
	int record;
	int expect;
	bool check;
};

static struct options read_options(int argc, char **argv)
{
	struct options o = { .record = -1, .expect = -1 };
	int c;

	while ((c = getopt(argc, argv, "c:tp:r:s:e:V")) != -1) {
		switch (c) {
		case 'c':
			o.path = optarg;
			break;
		case 't':
			o.check = true;
			break;
		case 'p':
			starter_pidfd = atoi(optarg);
			parent.fd = starter_pidfd;
			break;
		case 'r':
			o.record = atoi(optarg);
			break;
		case 's':
			servers.fd = atoi(optarg);
			break;
		case 'e':
			o.expect = atoi(optarg);
			break;
		case 'V':
			puts(VERSION);
			exit(0);
		default:
			show_usage();
		}
	}
	if (!o.path || optind != argc)
		show_usage();
	return o;
}

/* Set up everything that requires the event loop or is not permitted after
 * confine().
 */
static void start_serving(const struct options *o)
{
	signal(SIGPIPE, SIG_IGN);
	fresh_init(o->record);
	loop_init();
	if (starter_pidfd >= 0 && !watch_set(&parent, EPOLLIN))
		die("-p: %s", strerror(errno));
	dns_init("/etc/resolv.conf");
	where_init();
	if (servers.fd >= 0) {
		servers_moved(&servers, EPOLLIN);
		if (!watch_set(&servers, EPOLLIN))
			die("-s: %s", strerror(errno));
	}
	if (conf.origin)
		neigh_init();
	if (conf.nclients)
		helper_start();
	tcp_init();
	if (o->expect >= 0)
		expect_init(o->expect);
	udp_init();
}

int main(int argc, char **argv)
{
	struct options o = read_options(argc, argv);

	/* prefixed, because the messages appear among those of the daemon */
	log_init("shadowsocks", false, LOG_INFO);
	/* prevent ptrace and core dumps, since the memory contains keys */
	prctl(PR_SET_DUMPABLE, 0);
	crypto_init();
	conf_read(o.path);
	if (!conf.nservers && !conf.nclients)
		die("config: %s: neither server nor client", o.path);
	if (o.check)
		return 0;
	start_serving(&o);
	confine(conf.nservers);
	log_ready();
	loop_run();
}
