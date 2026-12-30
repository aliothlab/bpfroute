// SPDX-License-Identifier: GPL-2.0-or-later
/* Shadowsocks servers and clients. They run as two processes, each with its own
 * user, and only receive the part of the configuration they need. If one of
 * them is compromised, it has no access to the keys of the other or to the
 * resources of the daemon.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "shadowsocks: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <stdalign.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <grp.h>
#include <linux/capability.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/pidfd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include "address.h"
#include "child.h"
#include "conf.h"
#include "hosts.h"
#include "lex.h"
#include "parse.h"
#include "pin.h"
#include "shadowsocks.h"
#include "lib/compiler.h"
#include "lib/container_of.h"
#include "lib/log.h"
#include "lib/loop.h"

#define RECORD RUN_DIR "/newest-request"

#define CAP(cap) (1u << (cap))
/* only needed to start these two processes */
#define CAPS_USER (CAP(CAP_SETUID) | CAP(CAP_SETGID))
#define CAPS_SERVER CAP(CAP_NET_BIND_SERVICE)
#define CAPS_CLIENT (CAP(CAP_NET_BIND_SERVICE) | CAP(CAP_NET_RAW))

/* descriptor passed with an option */
struct given {
	const char *option;
	int fd;
};

#define GIVEN 2
/* first descriptor used for them, after stderr and the pidfd */
#define GIVEN_FD 4

struct role {
	const char *name;
	const char *title; /* process title and user name */
	__u32 caps;
	void (*put)(int fd);
	int conf; /* memfd with the configuration, as it contains the keys */
	struct given given[GIVEN];
	int ngiven;
	uid_t uid;
	gid_t gid;
	struct supervised process;
};

static void put_servers(int fd);
static void put_clients(int fd);
static bool role_start(struct supervised *s);

static struct role roles[] = {
	{ "server", SERVER_USER, CAPS_SERVER, put_servers, .conf = -1,
	  .process = { .name = "shadowsocks: server",
		       .start = role_start,
		       .again = 1,
		       .early = 5 } },
	{ "client", CLIENT_USER, CAPS_CLIENT, put_clients, .conf = -1,
	  .process = { .name = "shadowsocks: client",
		       .start = role_start,
		       .again = 1,
		       .early = 5 } },
};

static struct role *const end = roles + ARRAY_SIZE(roles);

static void role_give(struct role *r, const char *option, int fd)
{
	if (r->ngiven == GIVEN)
		die("%s: too many descriptors", r->name);
	r->given[r->ngiven++] = (struct given){ option, fd };
}

void shadowsocks_give(const char *option, int fd)
{
	role_give(&roles[1], option, fd);
}

static void put_address(int fd, const char *what, const struct ip *ip,
			__u16 port)
{
	dprintf(fd, is_v4(ip) ? "%s = %s:%u\n" : "%s = [%s]:%u\n", what,
		ip_str(ip), port);
}

static void put_key(int fd, const char *path)
{
	char key[KEY_TEXT + 1];
	const char *why;

	if (!conf_read_key(path, key, &why))
		die("%s: %s", path, why);
	dprintf(fd, "key = %s\n}\n", key);
	explicit_bzero(key, sizeof(key));
}

static void put_servers(int fd)
{
	const struct conf_in *in;
	int i;

	dprintf(fd, "origin = yes\n");
	for (in = conf->ins; in < conf->ins + conf->nins; in++) {
		dprintf(fd, "server %s {\n", in->name.s);
		if (!in->naddrs)
			dprintf(fd, "listen = %u\n", in->port);
		for (i = 0; i < in->naddrs; i++)
			put_address(fd, "listen", &in->addrs[i], in->port);
		put_key(fd, in->key);
	}
}

static void put_clients(int fd)
{
	const struct conf_out *o, *r;
	int i;

	for (o = conf->outs; o < conf->outs + conf->nouts; o++) {
		if (!o->shadowsocks)
			continue;
		dprintf(fd, "client %.*s {\nport = %u\n", OUT_NAME, o->name,
			o->port);
		put_address(fd, "server", &o->server.ip, ntohs(o->server.port));
		if (o->host && o->resolver[0]) {
			r = conf->outs;
			while (strcmp(r->name, o->resolver))
				r++;
			dprintf(fd, "name = %s\noutbound = %s\n", o->host,
				r->name);
			for (i = 0;
			     i < r->ndns && lex_exists("client", "resolver");
			     i++)
				put_address(fd, "resolver", &r->dns[i].ip,
					    ntohs(r->dns[i].port));
		}
		put_key(fd, o->key);
	}
}

/* Addresses of the servers named in /etc/hosts. The client has no access to
 * files, so they are sent through a pipe: the addresses of all servers in the
 * order of the configuration. A zero address means that the client has to
 * resolve the name. The daemon does not do this itself, because it runs as root
 * and responses are untrusted. It keeps both ends of the pipe; the running
 * client reads from the first one.
 */
static int addresses[2] = { -1, -1 };

/* Outbounds of type shadowsocks in the order of the configuration, as known to
 * the client. The order in conf.outs is different, see place.h.
 */
static struct server {
	char name[OUT_NAME];
	const char *host;
	char resolver[OUT_NAME];
	struct ip ip;
	bool gone; /* the missing name has been logged */
} servers[OUT_MAX];
static int nservers;

static struct watch hosts = { .fd = -1 };

static void tell_client(void)
{
	struct ip ips[OUT_MAX], old[OUT_MAX];
	size_t n = nservers * sizeof(*ips);
	int i;

	for (i = 0; i < nservers; i++)
		ips[i] = servers[i].ip;
	if (write(addresses[1], ips, n) == (ssize_t)n)
		return;
	/* the pipe is full of obsolete addresses, because the client has not
	 * been reading
	 */
	while (read(addresses[0], old, n) > 0)
		;
	if (write(addresses[1], ips, n) != (ssize_t)n)
		pr_warn("failed to pass server addresses to client: %s",
			strerror(errno));
}

static void log_server(const struct server *s, bool changed)
{
	if (is_zero(&s->ip))
		outbound_log(LOG_INFO, s->name,
			     "server %s %s in " HOSTS_PATH
			     ", client resolves it through %s",
			     s->host, changed ? "no longer" : "not",
			     s->resolver);
	else
		outbound_log(LOG_INFO, s->name,
			     "server %s %s to %s by " HOSTS_PATH, s->host,
			     changed ? "changed" : "resolved", ip_str(&s->ip));
}

/* If a name is removed from the file and there is no resolver, the server keeps
 * its address.
 */
static void look_up(void)
{
	bool changed = false;
	struct server *s;

	for (s = servers; s < servers + nservers; s++) {
		struct ip ip = {};

		if (!s->host)
			continue;
		if (!hosts_find(HOSTS_PATH, s->host, &ip) && !s->resolver[0]) {
			if (!s->gone)
				outbound_log(
					LOG_WARNING, s->name,
					"server %s no longer in " HOSTS_PATH
					", keeping %s",
					s->host, ip_str(&s->ip));
			s->gone = true;
			continue;
		}
		s->gone = false;
		if (!memcmp(&ip, &s->ip, sizeof(ip)))
			continue;
		s->ip = ip;
		changed = true;
		log_server(s, true);
	}
	if (changed)
		tell_client();
}

static void look_up_again(struct timer *t)
{
	(void)t;
	look_up();
}

/* Events after which the file is complete, and events that may be followed by
 * them. A new file is empty at first, and editors may remove the old file
 * before writing the new one, so the file is read after a short delay in that
 * case.
 */
#define COMPLETE (IN_CLOSE_WRITE | IN_MOVED_TO | IN_Q_OVERFLOW)
#define UNDERWAY (IN_CREATE | IN_DELETE | IN_MOVED_FROM)
static struct timers underway = { .ms = 1000, .fire = look_up_again };
static struct timer look_again;

static void on_hosts(struct watch *w, uint32_t events)
{
	char buf[4096] __aligned(alignof(struct inotify_event));
	const struct inotify_event *e;
	uint32_t what = 0;
	ssize_t n, i;

	(void)events;
	while ((n = read(w->fd, buf, sizeof(buf))) > 0)
		for (i = 0; i < n; i += sizeof(*e) + e->len) {
			e = (const void *)(buf + i);
			if (e->mask & IN_Q_OVERFLOW ||
			    (e->len && !strcmp(e->name, HOSTS_FILE)))
				what |= e->mask;
		}
	if (what & COMPLETE)
		look_up();
	if (what & UNDERWAY)
		timer_set(&underway, &look_again);
}

static void note_servers(void)
{
	const struct conf_out *o;
	struct server *s;

	for (o = conf->outs; o < conf->outs + conf->nouts; o++) {
		if (!o->shadowsocks)
			continue;
		s = &servers[nservers++];
		s->host = o->host;
		s->ip = o->server.ip;
		memcpy(s->name, o->name, sizeof(s->name));
		memcpy(s->resolver, o->resolver, sizeof(s->resolver));
	}
}

/* Watch the directory, because editors replace the file. Not used if no server
 * has a name.
 */
static void watch_hosts(void)
{
	const struct server *s;

	for (s = servers; s < servers + nservers && !s->host; s++)
		;
	if (s == servers + nservers)
		return;
	if (pipe2(addresses, O_CLOEXEC | O_NONBLOCK))
		die("pipe: %s", strerror(errno));
	role_give(&roles[1], "-s", addresses[0]);
	hosts = (struct watch){ .fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK),
				.ready = on_hosts };
	if (hosts.fd < 0 ||
	    inotify_add_watch(hosts.fd, HOSTS_DIR,
			      IN_CLOSE_WRITE | IN_MOVED_TO | UNDERWAY) < 0 ||
	    !watch_set(&hosts, EPOLLIN))
		die("inotify: " HOSTS_DIR ": %s", strerror(errno));
	timers_add(&underway);
	for (s = servers; s < servers + nservers; s++)
		if (s->host)
			log_server(s, false);
	/* changes since the configuration was read */
	look_up();
}

/* Written once, so that a restarted process uses the same configuration as the
 * programs, even if the files have changed.
 */
static void role_prepare(struct role *r, uid_t uid)
{
	struct passwd *pw = getpwuid(uid);

	if (!pw)
		die("%s: unknown user %u", r->name, uid);
	r->uid = uid;
	r->gid = pw->pw_gid;
	r->conf = memfd_create(r->title, MFD_CLOEXEC | MFD_NOEXEC_SEAL);
	if (r->conf < 0)
		die("memfd_create: %s", strerror(errno));
	dprintf(r->conf, "log-level = %s\n",
		log_levels[conf->log_level - LOG_ERR]);
	r->put(r->conf);
	if (fcntl(r->conf, F_ADD_SEALS,
		  F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE))
		die("memfd: %s", strerror(errno));
}

/* Timestamp of the latest request accepted by the servers, see src/ss/proto.c.
 * It survives a restart of the daemon, but not a reboot. The server receives
 * the open file, since its user has no access to it.
 */
static void open_record(void)
{
	int fd = open(RECORD, O_RDWR | O_CREAT | O_CLOEXEC, 0600);

	if (fd < 0 || ftruncate(fd, sizeof(__u64)))
		die(RECORD ": %s", strerror(errno));
	role_give(&roles[0], "-r", fd);
}

void shadowsocks_init(void)
{
	struct __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3,
						 0 };
	__u32 unused = CAPS_USER | CAPS_SERVER | CAPS_CLIENT;
	struct __user_cap_data_struct caps[2];
	struct role *r;

	if (conf->server_uid) {
		open_record();
		role_prepare(&roles[0], conf->server_uid);
	}
	if (conf->client_uid) {
		note_servers();
		watch_hosts();
		role_prepare(&roles[1], conf->client_uid);
	}
	/* also needed to start the monitor */
	if (conf->monitor.port)
		unused &= ~CAPS_USER;
	for (r = roles; r < end; r++)
		if (r->uid)
			unused &= ~(CAPS_USER | r->caps);
	if (syscall(SYS_capget, &head, caps))
		die("capget: %s", strerror(errno));
	caps[0].effective &= ~unused;
	caps[0].permitted &= ~unused;
	caps[0].inheritable &= ~unused;
	if (syscall(SYS_capset, &head, caps))
		die("capset: %s", strerror(errno));
}

/* The memory of the daemon contains the keys. */
static void set_limits(void)
{
	struct rlimit files, none = {};

	if (getrlimit(RLIMIT_NOFILE, &files))
		die("getrlimit: %s", strerror(errno));
	files.rlim_cur = files.rlim_max;
	if (setrlimit(RLIMIT_NOFILE, &files) || setrlimit(RLIMIT_CORE, &none))
		die("setrlimit: %s", strerror(errno));
}

static void drop_privileges(const struct role *r)
{
	struct __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3,
						 0 };
	struct __user_cap_data_struct caps[2] = { { .effective = r->caps,
						    .permitted = r->caps,
						    .inheritable = r->caps } };
	__u32 cap;

	if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) || setgroups(0, NULL) ||
	    setresgid(r->gid, r->gid, r->gid) ||
	    setresuid(r->uid, r->uid, r->uid) ||
	    syscall(SYS_capset, &head, caps) ||
	    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
		die("%s: failed to change user to %s: %s", r->name, r->title,
		    strerror(errno));
	for (cap = 0; cap < 32; cap++)
		if (r->caps & CAP(cap) &&
		    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0))
			die("%s: capability %u: %s", r->name, cap,
			    strerror(errno));
}

/* Start one of the programs. It inherits only the descriptors of its
 * configuration, a pidfd of the daemon, those given to it, and stderr, and an
 * empty environment. It drops its remaining privileges after it
 * has started to listen, see src/ss/confine.c.
 */
static void __noreturn exec_role(const struct role *r, int self)
{
	const char *argv[6 + 2 * GIVEN] = { r->title, "-c", "-", "-p", "3" };
	const char *stream = getenv("JOURNAL_STREAM");
	char env[64], *envp[] = { env, NULL };
	char numbers[GIVEN][sizeof("4")];
	int fds[GIVEN], i, last = 3;
	sigset_t unblocked;

	snprintf(env, sizeof(env), "JOURNAL_STREAM=%s", stream ? stream : "");
	sigemptyset(&unblocked);
	sigprocmask(SIG_SETMASK, &unblocked, NULL);
	if (lseek(r->conf, 0, SEEK_SET) || dup2(r->conf, STDIN_FILENO) < 0)
		die("%s: failed to pass configuration: %s", r->name,
		    strerror(errno));
	/* the numbers below may be in use by the others */
	self = fcntl(self, F_DUPFD, GIVEN_FD + GIVEN);
	for (i = 0; i < r->ngiven; i++)
		fds[i] = fcntl(r->given[i].fd, F_DUPFD, GIVEN_FD + GIVEN);
	for (i = 0; i < r->ngiven && last >= 0; i++) {
		last = dup2(fds[i], GIVEN_FD + i);
		snprintf(numbers[i], sizeof(numbers[i]), "%d", GIVEN_FD + i);
		argv[5 + 2 * i] = r->given[i].option;
		argv[6 + 2 * i] = numbers[i];
	}
	if (self < 0 || dup2(self, 3) < 0 || last < 0 ||
	    syscall(SYS_close_range, last + 1, ~0U, 0))
		die("%s: failed to pass descriptors: %s", r->name,
		    strerror(errno));
	set_limits();
	drop_privileges(r);
	execve(SHADOWSOCKS, (char **)argv, envp);
	die("%s: " SHADOWSOCKS ": %s", r->name, strerror(errno));
}

static void (*started)(void);

static bool role_start(struct supervised *s)
{
	struct role *r = container_of(s, struct role, process);
	int self = pidfd_open(getpid(), 0);
	pid_t pid;

	if (self < 0)
		return false;
	if (r == &roles[1] && addresses[1] >= 0)
		tell_client();
	pid = child_fork(&s->child);
	if (!pid)
		exec_role(r, self);
	close(self);
	if (pid > 0 && started)
		started();
	return pid > 0;
}

/* Both are always restarted. Without the client, connections through it are
 * refused.
 */
void shadowsocks_run(void (*each)(void))
{
	struct role *r;

	started = each;
	for (r = roles; r < end; r++)
		if (r->uid)
			supervise(&r->process);
}
