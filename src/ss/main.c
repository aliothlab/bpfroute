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
#include "log.h"
#include "loop.h"
#include "neigh.h"
#include "net.h"

static void starter_gone(struct watch *w, uint32_t events)
{
	(void)w;
	(void)events;
	exit(0);
}

static void __attribute__((noreturn)) usage(void)
{
	fputs("usage: shadowsocks -c FILE [-t | -p FD]\n"
	      "       shadowsocks -V\n"
	      "  -c FILE  the configuration, - is the standard input\n"
	      "  -t       only check it\n"
	      "  -p FD    end when the process of this pidfd has ended\n"
	      "  -V       print the version\n",
	      stderr);
	exit(2);
}

int main(int argc, char **argv)
{
	static struct watch parent = { .fd = -1, .ready = starter_gone };
	const char *path = NULL;
	bool check = false;
	int c;

	while ((c = getopt(argc, argv, "c:tp:V")) != -1) {
		switch (c) {
		case 'c':
			path = optarg;
			break;
		case 't':
			check = true;
			break;
		case 'p':
			parent.fd = starter = atoi(optarg);
			break;
		case 'V':
			puts(VERSION);
			return 0;
		default:
			usage();
		}
	}
	if (!path || optind != argc)
		usage();
	log_init();
	/* no trace and no dump of a process that has keys */
	prctl(PR_SET_DUMPABLE, 0);
	crypto_init();
	conf_read(path);
	if (!conf.nservers && !conf.nclients)
		die("config: %s: neither server nor client", path);
	if (check)
		return 0;
	signal(SIGPIPE, SIG_IGN);
	fresh_init();
	loop_init();
	if (starter >= 0 && !watch_set(&parent, EPOLLIN))
		die("-p: %s", strerror(errno));
	dns_init("/etc/resolv.conf");
	if (conf.origin)
		neigh_init();
	if (conf.nclients)
		helper_start();
	tcp_init();
	udp_init();
	confine(conf.nservers);
	pr_info("ready, servers: %d, clients: %d", conf.nservers,
		conf.nclients);
	loop_run();
}
