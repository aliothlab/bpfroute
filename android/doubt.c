// SPDX-License-Identifier: GPL-2.0-or-later
/* A server of Shadowsocks 2022 says nothing before the one behind it does. So to whoever
 * looks at the connections, a server that does not know the key or has another time is
 * the same as a place that takes a request and does not answer. One app that tries such
 * a place again and again on a phone that is idle would make a good server look bad.
 *
 * So when there is a doubt this program makes a request of its own, as "app server test"
 * does. Nothing is sent as long as there is none, or nobody wants to know.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "server: " __VA_ARGS__
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <bpf/bpf.h>
#include "address.h"
#include "child.h"
#include "conf.h"
#include "doubt.h"
#include "load.h"
#include "managed.h"
#include "map.h"
#include "parse.h"
#include "trial.h"
#include "bpf/android.h"
#include "lib/compiler.h"
#include "lib/log.h"

/* So many connections without an answer after one that had one. */
#define DOUBT_TIMES 3
/* seconds from one try to the next */
#define TRY_EVERY 60

static struct child child;

bool server_doubted(const struct server_health *h)
{
	return h->silent > h->answered &&
	       (!h->answered || h->nsilent >= DOUBT_TIMES);
}

bool server_silent(const struct server_health *h)
{
	return server_doubted(h) && h->tried > h->answered;
}

static __u32 ticks_now(void)
{
	struct timespec t;

	clock_gettime(CLOCK_BOOTTIME, &t);
	return t.tv_sec * TICKS + t.tv_nsec / (1000000000 / TICKS);
}

static void came(struct child *c, int status)
{
	int fd = bpf_map__fd(skel->maps.health), what = WEXITSTATUS(status);
	struct server_health h;
	__u32 zero = 0;

	(void)c;
	if (!WIFEXITED(status) || bpf_map_lookup_elem(fd, &zero, &h))
		return;
	if (what == TRIAL_OK) {
		h.answered = ticks_now();
		h.nsilent = 0;
		pr_info("it answers: some connections had no answer from what is behind it");
	} else if (what == TRIAL_SILENT) {
		h.tried = ticks_now();
		pr_warn("it does not answer: the key or the time is not the same there");
	} else {
		return;
	}
	bpf_map_update_elem(fd, &zero, &h, BPF_ANY);
}

static void __noreturn try(const struct conf_out *o)
{
	const char *why;
	char key[KEY_TEXT + 1], port[8], host[256];
	sigset_t unblocked;
	enum trial what;
	int ms;

	sigemptyset(&unblocked);
	sigprocmask(SIG_SETMASK, &unblocked, NULL);
	prctl(PR_SET_PDEATHSIG, SIGKILL);
	if (!conf_read_key(o->key, key, &why))
		die("%s: %s", o->key, why);
	snprintf(port, sizeof(port), "%u", ntohs(o->server.port));
	snprintf(host, sizeof(host), "%s", o->host ?: ip_str(&o->server.ip));
	prog_release();
	what = trial(host, port, key, &ms);
	explicit_bzero(key, sizeof(key));
	_exit(what);
}

void server_try(void)
{
	static __u32 last;
	int out = managed_server(conf);
	__u32 now = since_start();
	pid_t pid;

	if (out < 0 || conf->key_missing || child.pid ||
	    (last && now - last < TRY_EVERY))
		return;
	last = now;
	child.exited = came;
	pid = child_fork(&child);
	if (!pid)
		try(&conf->outs[out]);
	if (pid < 0)
		pr_warn("%s", strerror(errno));
}
