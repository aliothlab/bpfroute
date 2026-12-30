// SPDX-License-Identifier: GPL-2.0-or-later
/* A Shadowsocks 2022 server does not send anything until the destination does.
 * From the connections alone, a server that rejects the key or the timestamp
 * cannot be distinguished from a destination that accepts a request and does
 * not respond. A single app that keeps connecting to such a destination would
 * make a working server look broken.
 *
 * In this case, the daemon sends a request of its own through the server, like
 * "app server test". This only happens if the server is suspected and the app
 * is displaying the state.
 */
#define pr_fmt(...) "server: " __VA_ARGS__
#include <errno.h>
#include <signal.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <bpf/bpf.h>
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

/* number of consecutive connections without a response */
#define DOUBT_TIMES 3
/* minimum interval between tests in seconds */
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
		pr_info("responds, but some destinations do not");
	} else if (what == TRIAL_SILENT) {
		h.tried = ticks_now();
		pr_warn("no response, the key or the time does not match");
	} else {
		return;
	}
	bpf_map_update_elem(fd, &zero, &h, BPF_ANY);
}

static void __noreturn try(void)
{
	const char *why;
	char key[KEY_TEXT + 1], reason[REASON_MAX];
	struct server server;
	sigset_t unblocked;
	enum trial what;
	int ms;

	sigemptyset(&unblocked);
	sigprocmask(SIG_SETMASK, &unblocked, NULL);
	prctl(PR_SET_PDEATHSIG, SIGKILL);
	managed_says(conf, &server);
	if (!conf_read_key(server.key, key, &why))
		die("%s: %s", server.key, why);
	prog_release();
	what = trial(&server, key, &ms, reason);
	explicit_bzero(key, sizeof(key));
	_exit(what);
}

void server_try(void)
{
	static __u32 last;
	__u32 now = since_start();
	pid_t pid;

	if (managed_server(conf) < 0 || conf->key_missing || child.pid ||
	    (last && now - last < TRY_EVERY))
		return;
	last = now;
	child.exited = came;
	pid = child_fork(&child);
	if (!pid)
		try();
	if (pid < 0)
		pr_warn("%s", strerror(errno));
}
