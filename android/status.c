// SPDX-License-Identifier: GPL-2.0-or-later
/* bpfroute app state: state of the service, the network and the server, derived
 * from existing information. The server is evaluated from the connections of
 * the apps, and is only tested if the result is unclear, see doubt.c.
 */
#define pr_fmt(...) "state: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <bpf/bpf.h>
#include "address.h"
#include "app.h"
#include "check.h"
#include "conf.h"
#include "connections.h"
#include "control.h"
#include "doubt.h"
#include "hosts.h"
#include "known.h"
#include "load.h"
#include "managed.h"
#include "names.h"
#include "no_network.h"
#include "pin.h"
#include "rules.h"
#include "service.h"
#include "troubles.h"
#include "unlocked.h"
#include "bpf/android.h"
#include "lib/log.h"

/* Relevant parts of the configuration. host: address or name of the server,
 * empty if there is none.
 */
struct facts {
	bool good;
	bool server;
	char host[256];
	char key[256];
};

/* Uses a child process, because an invalid configuration exits. */
static struct facts facts_read(void)
{
	static struct conf c;
	struct facts facts = {};
	int fds[2], out;
	pid_t pid;

	if (pipe2(fds, O_CLOEXEC))
		die("pipe: %s", strerror(errno));
	pid = fork();
	if (!pid) {
		log_set_level(LOG_CRIT);
		check_read(CONF_PATH, &c);
		facts.good = true;
		out = managed_server(&c);
		if (out >= 0) {
			facts.server = true;
			snprintf(facts.host, sizeof(facts.host), "%s",
				 c.outs[out].host ?: "");
			snprintf(facts.key, sizeof(facts.key), "%s",
				 c.outs[out].key);
		}
		_exit(write(fds[1], &facts, sizeof(facts)) != sizeof(facts));
	}
	close(fds[1]);
	if (pid < 0 || read(fds[0], &facts, sizeof(facts)) != sizeof(facts))
		facts = (struct facts){};
	close(fds[0]);
	if (pid > 0)
		waitpid(pid, NULL, 0);
	return facts;
}

static const char *run_state(enum wanted wanted, const struct facts *facts)
{
	struct in_use in_use;

	if (wanted == WANT_OFF)
		return "off";
	/* the requested state may not have been applied yet */
	if (service_ready() && rules_in_use(&in_use) &&
	    (wanted == WANT_ON || in_use.held))
		return wanted == WANT_HOLD ? "hold" : "on";
	if (service_pid() || prog_there())
		return facts->good ? "starting" : "bad";
	return service_down() ? "down" : "off";
}

/* Whether an uplink is up and has an address that is not link-local. */
static enum known has_network(void)
{
	int uplinks = bpf_obj_get(CONFIG_DIR "/uplinks");
	const unsigned int up = IFF_UP | IFF_RUNNING;
	struct ifaddrs *all = NULL, *a;
	const struct sockaddr_in6 *in6;
	__u32 index, value;
	bool found = false;

	if (uplinks < 0)
		return UNKNOWN;
	if (getifaddrs(&all))
		all = NULL;
	for (a = all; a && !found; a = a->ifa_next) {
		if (!a->ifa_addr || (a->ifa_flags & up) != up)
			continue;
		in6 = (const void *)a->ifa_addr;
		if (a->ifa_addr->sa_family != AF_INET &&
		    (a->ifa_addr->sa_family != AF_INET6 ||
		     IN6_IS_ADDR_LINKLOCAL(&in6->sin6_addr)))
			continue;
		index = if_nametoindex(a->ifa_name);
		found = !bpf_map_lookup_elem(uplinks, &index, &value);
	}
	freeifaddrs(all);
	close(uplinks);
	return found ? YES : NO;
}

static const char *server_state(const struct facts *facts)
{
	int fd = bpf_obj_get(CONFIG_DIR "/health");
	struct server_health h = {};
	struct ip ip = {};
	__u32 zero = 0;

	if (fd < 0 || !facts->server)
		return NULL;
	connections_ask_servers();
	if (bpf_map_lookup_elem(fd, &zero, &h))
		h = (struct server_health){};
	close(fd);
	if (*facts->host) {
		hosts_find(HOSTS_PATH, facts->host, &ip);
		if (is_zero(&ip))
			return "unresolved";
	}
	if (h.unreachable > h.answered && h.unreachable >= h.silent)
		return "unreachable";
	if (server_doubted(&h))
		control_doubt();
	if (server_silent(&h))
		return "silent";
	return h.answered ? "ok" : NULL;
}

/* Reason why the server name cannot be resolved, or empty. */
static void read_reason(char reason[REASON_MAX])
{
	FILE *f = fopen(REASON_PATH, "re");

	if (!f)
		return;
	if (!fgets(reason, REASON_MAX, f))
		*reason = '\0';
	reason[strcspn(reason, "\n")] = '\0';
	fclose(f);
}

static const char *key_state(const struct facts *facts)
{
	if (!facts->server)
		return NULL;
	if (!access(facts->key, F_OK))
		return "ok";
	return strcmp(facts->key, APP_KEY) || unlocked() ? "missing" : "locked";
}

struct state {
	const char *run, *server, *key;
	enum module_state module;
	enum known net, no_network;
	long long since;
	char reason[REASON_MAX];
};

static bool same(const char *a, const char *b)
{
	return a == b || (a && b && !strcmp(a, b));
}

/* Read the configuration again if the file has changed, or if a problem may be
 * caused by other files.
 */
static const struct facts *facts_now(void)
{
	static struct facts facts;
	static struct stat was;
	struct stat now = {};

	if (stat(CONF_PATH, &now))
		facts = (struct facts){};
	else if (!facts.good || now.st_ino != was.st_ino ||
		 now.st_mtim.tv_sec != was.st_mtim.tv_sec ||
		 now.st_mtim.tv_nsec != was.st_mtim.tv_nsec)
		facts = facts_read();
	was = now;
	return &facts;
}

static void tell(const struct state *now)
{
	static const char *const known[] = { [UNKNOWN] = "null",
					     [NO] = "false",
					     [YES] = "true" };

	static const char *const modules[] = {
		[MODULE_OK] = "ok",
		[MODULE_RESTART] = "restart",
		[MODULE_DISABLED] = "disabled",
		[MODULE_REMOVED] = "removed",
		[MODULE_CORRUPT] = "corrupt",
	};

	printf("{\"t\":\"state\",\"v\":1,\"version\":\"" VERSION
	       "\",\"module\":\"%s\",\"run\":\"%s\",\"net\":%s,\"server\":",
	       modules[now->module], now->run, known[now->net]);
	app_string(now->server);
	fputs(",\"reason\":", stdout);
	app_string(*now->reason ? now->reason : NULL);
	fputs(",\"key\":", stdout);
	app_string(now->key);
	printf(",\"no-network\":%s", known[now->no_network]);
	if (now->since)
		printf(",\"since\":%lld}\n", now->since);
	else
		puts(",\"since\":null}");
}

void show_state(bool follow)
{
	struct state was = {}, now;
	const struct facts *facts;
	bool on;

	do {
		facts = facts_now();
		now = (struct state){ .run = run_state(service_wanted(), facts),
				      .module = service_module() };
		on = strcmp(now.run, "off") && strcmp(now.run, "down");
		now.key = key_state(facts);
		now.server = on ? server_state(facts) : NULL;
		if (same(now.server, "unresolved"))
			read_reason(now.reason);
		now.net = on ? has_network() : UNKNOWN;
		now.no_network = no_network_supported();
		now.since = on ? prog_since() : 0;
		if (!same(was.run, now.run) || was.module != now.module ||
		    !same(was.key, now.key) || !same(was.server, now.server) ||
		    strcmp(was.reason, now.reason) || was.net != now.net ||
		    was.no_network != now.no_network || was.since != now.since)
			tell(&now);
		was = now;
		troubles_show(on);
	} while (follow && app_goes_on());
}
