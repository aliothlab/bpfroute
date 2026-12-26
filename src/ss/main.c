// SPDX-License-Identifier: GPL-2.0-or-later
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/capability.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include "conf.h"
#include "crypto.h"
#include "dns.h"
#include "log.h"
#include "loop.h"
#include "neigh.h"
#include "net.h"

/* sd_notify(3), which is one datagram. */
static void ready(void)
{
	const char *path = getenv("NOTIFY_SOCKET");
	struct sockaddr_un to = { .sun_family = AF_UNIX };
	size_t n = path ? strlen(path) : 0;
	int fd;

	if (!n || n >= sizeof(to.sun_path))
		return;
	memcpy(to.sun_path, path, n);
	if (*path == '@')
		to.sun_path[0] = 0;
	fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0 || sendto(fd, "READY=1", 7, MSG_NOSIGNAL, (void *)&to,
			     offsetof(struct sockaddr_un, sun_path) + n) != 7)
		pr_warn("cannot tell systemd: %s", strerror(errno));
	if (fd >= 0)
		close(fd);
}

/* Who runs this program may have the configuration only as systemd hands it over
 * at the start, so with another one it has to be started again. The file itself
 * it cannot read, but it sees when there is another one or none.
 */
#define EXIT_GONE 3 /* the unit file knows it */
static const char *watched;

/* also before it was ready: that is no failure */
static void __attribute__((noreturn)) end(int status)
{
	ready();
	exit(status);
}

static void check_watched(void)
{
	struct stat st;

	if (stat(watched, &st)) {
		pr_info("no configuration any more, ending");
		end(EXIT_GONE);
	}
	if (st.st_ino != conf.file) {
		pr_info("another configuration, ending");
		end(0);
	}
}

static void watched_ready(struct watch *w, uint32_t events)
{
	char buf[4096] __attribute__((aligned(8)));

	(void)events;
	while (read(w->fd, buf, sizeof(buf)) > 0)
		;
	check_watched();
}

static void watch_conf(void)
{
	static struct watch w = { .ready = watched_ready };
	char dir[PATH_MAX];
	char *slash;

	snprintf(dir, sizeof(dir), "%s", watched);
	slash = strrchr(dir, '/');
	if (!slash)
		die("-w takes an absolute path");
	*slash = 0;
	w.fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	if (w.fd < 0 ||
	    inotify_add_watch(w.fd, dir,
			      IN_MOVED_TO | IN_DELETE | IN_DELETE_SELF |
				      IN_ONLYDIR) < 0 ||
	    !watch_set(&w, EPOLLIN))
		die("cannot watch %s: %s", dir, strerror(errno));
	/* it may have been exchanged before this */
	check_watched();
}

/* From here on nothing that comes from the network can use a privilege. */
static void drop_privileges(void)
{
	struct __user_cap_header_struct head = {
		.version = _LINUX_CAPABILITY_VERSION_3
	};
	struct __user_cap_data_struct none[2] = {};

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
	    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) ||
	    syscall(SYS_capset, &head, none))
		die("cannot drop privileges: %s", strerror(errno));
}

static void __attribute__((noreturn)) usage(void)
{
	fputs("usage: shadowsocks -c FILE [-t | -w FILE]\n"
	      "       shadowsocks -V\n"
	      "  -c FILE  the configuration\n"
	      "  -t       only check it\n"
	      "  -w FILE  end when this is not the file it came from any more\n"
	      "  -V       print the version\n",
	      stderr);
	exit(2);
}

int main(int argc, char **argv)
{
	const char *path = NULL;
	bool check = false;
	int c;

	while ((c = getopt(argc, argv, "c:tw:V")) != -1) {
		switch (c) {
		case 'c':
			path = optarg;
			break;
		case 't':
			check = true;
			break;
		case 'w':
			watched = optarg;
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
	crypto_init();
	conf_read(path);
	if (watched)
		check_watched();
	if (!conf.nservers && !conf.nclients)
		die("config: %s: neither server nor client", path);
	if (check)
		return 0;
	signal(SIGPIPE, SIG_IGN);
	fresh_init();
	loop_init();
	if (watched)
		watch_conf();
	dns_init("/etc/resolv.conf");
	if (conf.origin)
		neigh_init();
	if (conf.nclients)
		helper_start();
	tcp_init();
	udp_init();
	drop_privileges();
	pr_info("ready, servers: %d, clients: %d", conf.nservers,
		conf.nclients);
	ready();
	loop_run();
}
