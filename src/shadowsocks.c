// SPDX-License-Identifier: GPL-2.0-or-later
/* The servers and the clients of shadowsocks are two processes beside this one:
 * they run another program, each as a user of its own, and know no more of the
 * configuration than they need. What one of them gives away is not in the other,
 * and nothing of what this process holds is in either.
 */
#define _GNU_SOURCE
#define pr_fmt(fmt) "shadowsocks: " fmt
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
#include <sys/wait.h>
#include "child.h"
#include "daemon.h"
#include "hosts.h"

#define RECORD RUN_DIR "/newest-request"

#define CAP(cap) (1u << (cap))
/* only for these two: this process itself never needs them */
#define CAPS_USER (CAP(CAP_SETUID) | CAP(CAP_SETGID))
#define CAPS_SERVER CAP(CAP_NET_BIND_SERVICE)
#define CAPS_CLIENT (CAP(CAP_NET_BIND_SERVICE) | CAP(CAP_NET_RAW))

struct role {
	const char *name;
	char *title; /* what ps shows, and the name of its user */
	__u32 caps;
	void (*put)(int fd);
	int conf; /* in memory, there is no file with the keys together */
	const char *option;
	int given; /* the descriptor that it gets with this option, or -1 */
	uid_t uid;
	gid_t gid;
	pid_t pid;
	int64_t since;
	struct timers clock; /* as this one alone waits for differing times */
	struct timer again;
};

static void put_servers(int fd);
static void put_clients(int fd);
static void start_again(struct timer *t);

static struct role roles[] = {
	{ "server", SERVER_USER, CAPS_SERVER, put_servers, .conf = -1,
	  .option = "-r", .given = -1 },
	{ "client", CLIENT_USER, CAPS_CLIENT, put_clients, .conf = -1,
	  .option = "-s", .given = -1 },
};

static struct role *const end = roles + sizeof(roles) / sizeof(*roles);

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
	for (in = conf.ins; in < conf.ins + conf.nins; in++) {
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

	for (o = conf.outs; o < conf.outs + conf.nouts; o++) {
		if (!o->shadowsocks)
			continue;
		dprintf(fd, "client %.*s {\nport = %u\n", OUT_NAME, o->name,
			o->port);
		put_address(fd, "server", &o->server.ip, ntohs(o->server.port));
		if (o->host && o->resolver[0]) {
			r = conf.outs;
			while (strcmp(r->name, o->resolver))
				r++;
			dprintf(fd, "name = %s\noutbound = %s\n", o->host,
				r->name);
			for (i = 0; i < r->ndns; i++)
				put_address(fd, "resolver", &r->dns[i].ip,
					    ntohs(r->dns[i].port));
		}
		put_key(fd, o->key);
	}
}

/* Where the servers are that have a name in /etc/hosts. The client cannot read
 * files, so it is told: the addresses of all, in the order of the configuration,
 * zeros for one that is not there, which the client asks its resolvers for. This
 * process does not: it is root, and what they answer comes from outside.
 * This process has both ends of the pipe, the client that runs reads from it.
 */
static int addresses = -1;
static struct watch hosts = { .fd = -1 };

static void tell_client(void)
{
	struct ip ips[OUT_MAX], old[OUT_MAX];
	const struct conf_out *o;
	size_t n = 0;

	for (o = conf.outs; o < conf.outs + conf.nouts; o++)
		if (o->shadowsocks)
			ips[n++] = o->server.ip;
	n *= sizeof(*ips);
	if (write(addresses, ips, n) == (ssize_t)n)
		return;
	/* full, of what holds no more: nobody has read for long */
	while (read(roles[1].given, old, n) > 0)
		;
	if (write(addresses, ips, n) != (ssize_t)n)
		pr_warn("failed to pass server addresses to client: %s",
			strerror(errno));
}

static void log_server(const struct conf_out *o, bool changed)
{
	if (is_zero(&o->server.ip))
		outbound_log(LOG_INFO, o->name,
			     "server %s %s in " HOSTS_PATH
			     ", client resolves it through %s",
			     o->host, changed ? "no longer" : "not",
			     o->resolver);
	else
		outbound_log(LOG_INFO, o->name,
			     "server %s %s to %s by " HOSTS_PATH, o->host,
			     changed ? "changed" : "resolved",
			     ip_str(&o->server.ip));
}

/* A server whose name has gone stays where it is if nobody can be asked. */
static void look_up(void)
{
	static bool gone[OUT_MAX];
	bool changed = false;
	struct conf_out *o;

	for (o = conf.outs; o < conf.outs + conf.nouts; o++) {
		bool *lost = &gone[o - conf.outs];
		struct ip ip = {};

		if (!o->host)
			continue;
		if (!hosts_find(HOSTS_PATH, o->host, &ip) && !o->resolver[0]) {
			if (!*lost)
				outbound_log(
					LOG_WARNING, o->name,
					"server %s no longer in " HOSTS_PATH
					", keeping %s",
					o->host, ip_str(&o->server.ip));
			*lost = true;
			continue;
		}
		*lost = false;
		if (!memcmp(&ip, &o->server.ip, sizeof(ip)))
			continue;
		o->server.ip = ip;
		changed = true;
		log_server(o, true);
	}
	if (changed)
		tell_client();
}

static void look_up_again(struct timer *t)
{
	(void)t;
	look_up();
}

/* A file that has been written, or that has come whole. One that is made is
 * empty at first, and an editor may take the old one away before it writes the
 * new one: then a moment later is early enough.
 */
#define COMPLETE (IN_CLOSE_WRITE | IN_MOVED_TO | IN_Q_OVERFLOW)
#define UNDERWAY (IN_CREATE | IN_DELETE | IN_MOVED_FROM)
static struct timers underway = { .ms = 1000, .fire = look_up_again };
static struct timer look_again;

static void on_hosts(struct watch *w, uint32_t events)
{
	char buf[4096] __attribute__((aligned(alignof(struct inotify_event))));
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

/* An editor puts another file in the place of the old one, so it is the
 * directory that is watched. Without names nothing is.
 */
static void watch_hosts(void)
{
	const struct conf_out *o;
	int fds[2];

	for (o = conf.outs; o < conf.outs + conf.nouts && !o->host; o++)
		;
	if (o == conf.outs + conf.nouts)
		return;
	if (pipe2(fds, O_CLOEXEC | O_NONBLOCK))
		die("pipe: %s", strerror(errno));
	roles[1].given = fds[0];
	addresses = fds[1];
	hosts = (struct watch){ .fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK),
				.ready = on_hosts };
	if (hosts.fd < 0 ||
	    inotify_add_watch(hosts.fd, HOSTS_DIR,
			      IN_CLOSE_WRITE | IN_MOVED_TO | UNDERWAY) < 0 ||
	    !watch_set(&hosts, EPOLLIN))
		die("inotify: " HOSTS_DIR ": %s", strerror(errno));
	timers_add(&underway);
	for (o = conf.outs; o < conf.outs + conf.nouts; o++)
		if (o->host)
			log_server(o, false);
	/* it may have changed since the configuration was read */
	look_up();
}

/* Written once: one that is started again gets what the kernel programs of this
 * run were made from, whatever became of the files.
 */
static void prepare(struct role *r, uid_t uid)
{
	struct passwd *pw = getpwuid(uid);

	if (!pw)
		die("%s: no user %u", r->name, uid);
	r->uid = uid;
	r->gid = pw->pw_gid;
	r->conf = memfd_create(r->title, MFD_CLOEXEC | MFD_NOEXEC_SEAL);
	if (r->conf < 0)
		die("memfd_create: %s", strerror(errno));
	dprintf(r->conf, "log-level = %s\n",
		log_levels[conf.log_level - LOG_ERR]);
	r->put(r->conf);
	if (fcntl(r->conf, F_ADD_SEALS,
		  F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE))
		die("memfd: %s", strerror(errno));
	r->clock.fire = start_again;
	timers_add(&r->clock);
}

/* How new the requests were that the servers have taken, src/ss/proto.c. It stays
 * when this process ends, and goes with the machine. The user of the servers
 * cannot open it, the server gets it open.
 */
static void open_record(void)
{
	int fd = open(RECORD, O_RDWR | O_CREAT | O_CLOEXEC, 0600);

	if (fd < 0 || ftruncate(fd, sizeof(__u64)))
		die(RECORD ": %s", strerror(errno));
	roles[0].given = fd;
}

void shadowsocks_init(void)
{
	struct __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3,
						 0 };
	__u32 unused = CAPS_USER | CAPS_SERVER | CAPS_CLIENT;
	struct __user_cap_data_struct caps[2];
	struct role *r;

	if (conf.server_uid) {
		open_record();
		prepare(&roles[0], conf.server_uid);
	}
	if (conf.client_uid) {
		watch_hosts();
		prepare(&roles[1], conf.client_uid);
	}
	/* the monitor has a user of its own too */
	if (conf.monitor.port)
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

/* Nothing of this process goes along: no descriptor but its configuration, this
 * process to watch, news of the addresses or the record above, and where it logs
 * to; no memory, no environment. The program shuts itself in once it listens, see
 * src/ss/confine.c.
 */
static void __attribute__((noreturn)) become(const struct role *r, int self)
{
	struct __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3,
						 0 };
	struct __user_cap_data_struct caps[2] = { { .effective = r->caps,
						    .permitted = r->caps,
						    .inheritable = r->caps } };
	char *argv[] = { r->title,	    "-c", "-", "-p", "3",
			 (char *)r->option, "4",  NULL };
	const char *stream = getenv("JOURNAL_STREAM");
	struct rlimit files, none = {};
	int given = -1, last = 3;
	char env[64], *envp[] = { env, NULL };
	sigset_t unblocked;
	__u32 cap;

	snprintf(env, sizeof(env), "JOURNAL_STREAM=%s", stream ? stream : "");
	sigemptyset(&unblocked);
	sigprocmask(SIG_SETMASK, &unblocked, NULL);
	if (lseek(r->conf, 0, SEEK_SET) || dup2(r->conf, STDIN_FILENO) < 0)
		die("%s: its configuration: %s", r->name, strerror(errno));
	self = fcntl(self, F_DUPFD, 5);
	if (r->given >= 0) {
		given = fcntl(r->given, F_DUPFD, 5);
		last = dup2(given, 4);
	} else {
		argv[5] = NULL;
	}
	if (self < 0 || dup2(self, 3) < 0 || last < 0 ||
	    syscall(SYS_close_range, last + 1, ~0U, 0))
		die("%s: descriptors: %s", r->name, strerror(errno));
	if (getrlimit(RLIMIT_NOFILE, &files))
		die("getrlimit: %s", strerror(errno));
	files.rlim_cur = files.rlim_max;
	/* the keys are in its memory */
	if (setrlimit(RLIMIT_NOFILE, &files) || setrlimit(RLIMIT_CORE, &none))
		die("setrlimit: %s", strerror(errno));
	if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) || setgroups(0, NULL) ||
	    setresgid(r->gid, r->gid, r->gid) ||
	    setresuid(r->uid, r->uid, r->uid) ||
	    syscall(SYS_capset, &head, caps) ||
	    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
		die("%s: cannot become %s: %s", r->name, r->title,
		    strerror(errno));
	for (cap = 0; cap < 32; cap++)
		if (r->caps & CAP(cap) &&
		    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0))
			die("%s: capability %u: %s", r->name, cap,
			    strerror(errno));
	execve(SHADOWSOCKS, argv, envp);
	die("%s: " SHADOWSOCKS ": %s", r->name, strerror(errno));
}

static void start(struct role *r)
{
	int self = pidfd_open(getpid(), 0);

	if (self < 0)
		die("pidfd_open: %s", strerror(errno));
	if (r == &roles[1] && r->given >= 0)
		tell_client();
	r->since = loop_now();
	r->pid = fork();
	if (!r->pid)
		become(r, self);
	if (r->pid < 0) {
		pr_ratelimited(LOG_WARNING,
			       "failed to fork %s: %s, retrying in 5 s",
			       r->name, strerror(errno));
		r->pid = 0;
		r->clock.ms = 5000;
		timer_set(&r->clock, &r->again);
	}
	close(self);
}

static void start_again(struct timer *t)
{
	start(container_of(t, struct role, again));
}

void shadowsocks_run(void)
{
	struct role *r;

	for (r = roles; r < end; r++)
		if (r->uid)
			start(r);
}

/* Without a client what is meant for it is refused, so it is always started
 * again. Returns whether it was one of these.
 */
bool shadowsocks_exited(pid_t pid, int status)
{
	char text[CHILD_STATUS];
	struct role *r;
	int wait;

	for (r = roles; r < end; r++) {
		if (r->pid != pid)
			continue;
		wait = loop_now() - r->since >= 10000 ? 1 : 5;
		r->pid = 0;
		r->clock.ms = wait * 1000;
		timer_set(&r->clock, &r->again);
		pr_warn("%s %s, restarting in %d s", r->name,
			child_status_str(status, text), wait);
		return true;
	}
	return false;
}
