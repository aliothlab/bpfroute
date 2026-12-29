// SPDX-License-Identifier: GPL-2.0-or-later
/* See app.h. The commands that change something read all of it first, check it,
 * and write each file beside the one that is there: only then do they take
 * their places.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "app: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include "address.h"
#include "app.h"
#include "check.h"
#include "cmd.h"
#include "conf.h"
#include "control.h"
#include "language.h"
#include "load.h"
#include "managed.h"
#include "note.h"
#include "parse.h"
#include "platform.h"
#include "remove.h"
#include "replace.h"
#include "rules.h"
#include "service.h"
#include "shown.h"
#include "trial.h"
#include "unlocked.h"
#include "value.h"
#include "bpf/android.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/strscpy.h"

/* Why a command has failed: the word for the program, and what its log may say,
 * which has no address and no key. What it has printed besides may have.
 */
enum failure {
	FAILED,
	SYNTAX,
	TOO_MANY,
	NO_SERVER,
	CUSTOM,
	CONFIG,
	NO_APP,
	LOCKED,
	DOWN,
	KERNEL,
	STOPPED,
	/* in the order of enum trial */
	UNRESOLVED,
	UNREACHABLE,
	SILENT,
	TIMEOUT,
};

static const struct {
	const char *word, *text;
} failures[] = {
	[FAILED] = { "failed", "something else went wrong, see bpfroute log" },
	[SYNTAX] = { "syntax",
		     "a line of the input is wrong, or end is missing" },
	[TOO_MANY] = { "too-many", "more apps than the tables take" },
	[NO_SERVER] = { "no-server", "there is no server yet" },
	[CUSTOM] = { "custom", "the configuration has rules of its own" },
	[CONFIG] = { "config", "the configuration has a mistake" },
	[NO_APP] = { "no-app", "the directory of the app is not there" },
	[LOCKED] = { "locked", "the phone has not been unlocked yet" },
	[DOWN] = { "down", "init does not know the service" },
	[KERNEL] = { "kernel", "the kernel cannot run it" },
	[STOPPED] = { "stopped", "another command has stopped it meanwhile" },
	[UNRESOLVED] = { "unresolved", "the name of the server is not found" },
	[UNREACHABLE] = { "unreachable", "no connection to the server" },
	[SILENT] = { "silent", "the server does not answer to this key" },
	[TIMEOUT] = { "timeout", "not done within 30 seconds, it goes on" },
};

/* What is at fault if the program ends from here on. */
static enum failure blame;
/* more about it, or empty */
static char reason[REASON_MAX];
static pid_t self;
/* What the user wants is written before it is known that it can be. */
static struct {
	bool open;
	enum wanted was, want;
} wanted;

/* Whatever ends the program does so by exit(). A child has its own end. */
static void say_failure(void)
{
	if (getpid() != self)
		return;
	if (wanted.open && service_wanted() == wanted.want)
		service_want(wanted.was);
	if (blame >= ARRAY_SIZE(failures))
		return;
	printf("{\"t\":\"error\",\"code\":\"%s\",\"message\":\"%s\"",
	       failures[blame].word, failures[blame].text);
	if (*reason)
		printf(",\"reason\":\"%s\"", reason);
	puts("}");
}

static void __noreturn fail_with(enum failure why)
{
	blame = why;
	exit(EXIT_FAILURE);
}

static void done(void)
{
	blame = ARRAY_SIZE(failures);
}

void app_string(const char *s)
{
	size_t n;

	if (!s) {
		fputs("null", stdout);
		return;
	}
	putchar('"');
	for (; *s; s += n) {
		n = mbrlen(s, MB_CUR_MAX, &(mbstate_t){});
		if (n > MB_CUR_MAX)
			n = 1; /* not UTF-8: a name can have any bytes */
		if (*s == '"' || *s == '\\')
			printf("\\%c", *s);
		else if (n == 1 && (*s < 0x20 || *s > 0x7e))
			printf("\\u%04x", (unsigned char)*s);
		else
			fwrite(s, 1, n, stdout);
	}
	putchar('"');
}

#define EVERY_MS 1000

bool app_goes_on(void)
{
	struct pollfd in = { .fd = STDIN_FILENO, .events = POLLIN };
	struct timespec now, end;
	char none[64];
	int left;

	if (fflush(stdout))
		return false;
	clock_gettime(CLOCK_MONOTONIC, &end);
	end.tv_sec += EVERY_MS / 1000;
	for (;;) {
		clock_gettime(CLOCK_MONOTONIC, &now);
		left = (end.tv_sec - now.tv_sec) * 1000 +
		       (end.tv_nsec - now.tv_nsec) / 1000000;
		if (left <= 0 || !poll(&in, 1, left))
			return true;
		if (read(STDIN_FILENO, none, sizeof(none)) <= 0)
			return false;
	}
}

/* ---- the configuration as it is ---- */

static struct conf now;

static bool there(const char *path)
{
	return !access(path, F_OK);
}

/* False if there is none. */
static bool read_now(void)
{
	static bool was_read;

	if (!was_read && there(CONF_PATH)) {
		blame = CONFIG;
		check_read(CONF_PATH, &now);
		blame = FAILED;
		was_read = true;
	}
	return was_read;
}

static const struct conf_out *server_now(void)
{
	int out = read_now() ? managed_server(&now) : -1;

	return out < 0 ? NULL : &now.outs[out];
}

static void need_server(void)
{
	if (!read_now() || !now.client_uid)
		fail_with(NO_SERVER);
}

static char *text_now(void)
{
	char *text = NULL;
	size_t size = 0;
	FILE *f = fopen(CONF_PATH, "re");

	if (!f || getdelim(&text, &size, '\0', f) < 0)
		die(CONF_PATH ": %s", strerror(errno));
	fclose(f);
	return text;
}

static struct common common_now(void)
{
	struct common c = { .proxy = true, .dns = PROXY_DNS };
	char word[64];
	struct ip ip;
	FILE *f;

	if (read_now()) {
		c.proxy = managed_default_proxy(&now);
		c.lan = managed_lan(&now);
		snprintf(c.dns, sizeof(c.dns), "%s",
			 managed_proxy_dns(&now) ?: "");
		return c;
	}
	f = fopen(DEFAULT_PATH, "re");
	while (f && fgets(word, sizeof(word), f)) {
		word[strcspn(word, "\n")] = '\0';
		if (!strcmp(word, OUT_DIRECT))
			c.proxy = false;
		else if (!strcmp(word, "lan"))
			c.lan = true;
		else if (ip_parse(word, &ip))
			snprintf(c.dns, sizeof(c.dns), "%s", ip_str(&ip));
	}
	if (f)
		fclose(f);
	return c;
}

static void write_common(const struct common *c)
{
	char text[32 + sizeof(c->dns)];

	snprintf(text, sizeof(text), "%s\n%s%s\n",
		 c->proxy ? OUT_PROXY : OUT_DIRECT, c->lan ? "lan\n" : "",
		 c->dns);
	replace_write(DEFAULT_PATH, text, strlen(text));
}

/* ---- which app goes where ---- */

struct entry {
	char name[256]; /* as the lists have it, with the user */
	int list;
};

struct entries {
	struct entry *e;
	size_t n;
};

static const struct entry *find_entry(const struct entries *all,
				      const char *name)
{
	size_t i;

	for (i = 0; i < all->n; i++)
		if (!strcmp(all->e[i].name, name))
			return &all->e[i];
	return NULL;
}

/* Of a rule that comes later it is not. */
static void add_entry(void *ctx, int list, const char *name, int user)
{
	struct entries *all = ctx;
	char full[sizeof(all->e->name)];

	if (snprintf(full, sizeof(full), "%s@%d", name, user) >=
	    (int)sizeof(full))
		return;
	if (find_entry(all, full))
		return;
	if (!(all->n & (all->n - 1))) {
		all->e = reallocarray(all->e, all->n ? 2 * all->n : 1,
				      sizeof(*all->e));
		if (!all->e)
			die("out of memory");
	}
	all->e[all->n].list = list;
	strscpy(all->e[all->n++].name, full, sizeof(all->e->name));
}

static void write_lists(const struct entries *all)
{
	char *text;
	size_t len, i;
	FILE *f;
	int list;

	for (list = 0; list < LISTS; list++) {
		f = open_memstream(&text, &len);
		for (i = 0; f && i < all->n; i++)
			if (all->e[i].list == list)
				fprintf(f, "%s\n", all->e[i].name);
		if (!f || fclose(f))
			die("out of memory");
		replace_write(managed_list(list), text, len);
		free(text);
	}
}

static void lists_done(void)
{
	int list;

	for (list = 0; list < LISTS; list++)
		replace_done(managed_list(list));
}

static void show_routes(void)
{
	struct entries all = {};
	size_t i;

	managed_import(read_now() ? &now : NULL, add_entry, &all);
	printf("{\"t\":\"routes\",\"default\":\"%s\",\"apps\":[",
	       common_now().proxy ? "proxy" : "direct");
	for (i = 0; i < all.n; i++)
		printf("%s{\"app\":\"%s\",\"route\":\"%s\"}", i ? "," : "",
		       all.e[i].name, list_words[all.e[i].list]);
	puts("]}");
}

/* The next line of the input as WORD VALUE. False at its end, which has to be
 * said: half of it must not be taken for the whole.
 */
static bool next_line(const char **word, char **value)
{
	static char *line;
	static size_t size;
	char *space;

	if (getline(&line, &size, stdin) < 0)
		fail_with(SYNTAX);
	line[strcspn(line, "\r\n")] = '\0';
	*word = line;
	if (!strcmp(line, "end"))
		return false;
	space = strchr(line, ' ');
	if (!space || !space[1])
		fail_with(SYNTAX);
	*space = '\0';
	*value = space + 1;
	return true;
}

/* Whether what is not in a list goes by the proxy. */
static bool read_routes(struct entries *all)
{
	const char *word;
	struct app_bits app;
	int proxy = -1, list;
	char *value;

	while (next_line(&word, &value)) {
		if (!strcmp(word, "default")) {
			if (proxy >= 0 ||
			    (strcmp(value, "proxy") && strcmp(value, "direct")))
				fail_with(SYNTAX);
			proxy = !strcmp(value, "proxy");
			continue;
		}
		for (list = 0; list < LISTS && strcmp(word, list_words[list]);
		     list++)
			;
		if (list == LISTS || !parse_app(value, &app) || app.user < 0 ||
		    find_entry(all, value))
			fail_with(SYNTAX);
		add_entry(all, list, app.name, app.user);
		free(app.name);
		if (all->n > APPS_MAX)
			fail_with(TOO_MANY);
	}
	if (proxy < 0)
		fail_with(SYNTAX);
	return proxy;
}

/* What was written is used by whoever runs: nobody, if it is stopped meanwhile.
 */
static void exchange(void)
{
	if (!service_pid())
		return;
	blame = TIMEOUT;
	if (!service_exchange() && service_wanted() != WANT_OFF)
		exit(EXIT_FAILURE);
	blame = FAILED;
}

/* text is given back. */
static void write_conf(char *text)
{
	replace_write(CONF_PATH, text, strlen(text));
	free(text);
	blame = CONFIG;
	if (!check_good(CONF_PATH ".new"))
		exit(EXIT_FAILURE);
	blame = FAILED;
}

static void set_routes(void)
{
	struct entries all = {};
	bool proxy = read_routes(&all), other;
	struct common common;

	replace_alone();
	if (!read_now()) {
		/* put_server() goes by it */
		write_lists(&all);
		common = common_now();
		common.proxy = proxy;
		write_common(&common);
		lists_done();
		replace_done(DEFAULT_PATH);
		return;
	}
	if (!managed(&now))
		fail_with(CUSTOM);
	other = proxy != managed_default_proxy(&now);
	write_lists(&all);
	if (other)
		write_conf(managed_edit(text_now(), &now, NULL, proxy));
	lists_done();
	if (other) {
		replace_done(CONF_PATH);
		exchange();
	} else {
		control_apps_changed();
	}
}

/* ---- what holds for all apps ---- */

/* Android's own, NetworkStackUtils.java: 0 is that no network is asked whether
 * it leads anywhere. Unless it is that one the networks are asked. A network
 * goes by what it was when the phone joined it.
 */
#define CHECK "global", "captive_portal_mode"
#define CMD_WITHIN 5000 /* ms */

/* 1, 0, or -1 if the system does not answer. */
static int network_check(void)
{
	char *const argv[] = { "cmd", "settings", "get", CHECK, NULL };
	char *said = cmd_says(argv, CMD_WITHIN);
	int on = said && *said ? strcmp(said, "0\n") != 0 : -1;

	free(said);
	return on;
}

static void set_network_check(bool on)
{
	char *const put[] = { "cmd", "settings", "put", CHECK, "0", NULL };
	char *const delete[] = { "cmd", "settings", "delete", CHECK, NULL };

	free(cmd_says(on ? delete : put, CMD_WITHIN));
	if (network_check() != on)
		die("the settings of the system did not change");
}

static void show_options(void)
{
	static const char *const words[] = { "null", "false", "true" };

	const struct common c = common_now();

	printf("{\"t\":\"options\",\"lan\":%s,\"network-check\":%s,\"proxy-dns\":",
	       words[c.lan + 1], words[network_check() + 1]);
	if (*c.dns)
		printf("\"%s\"}\n", c.dns);
	else
		puts("null}");
}

static void set_common(const struct common *c)
{
	const struct common was = common_now();
	const bool other_dns = strcmp(c->dns, was.dns);
	char *text;

	if (c->lan == was.lan && !other_dns)
		return;
	if (!read_now()) {
		write_common(c);
		replace_done(DEFAULT_PATH);
		return;
	}
	if (!managed(&now))
		fail_with(CUSTOM);
	text = text_now();
	if (c->lan != was.lan)
		text = managed_with_lan(text, c->lan);
	if (other_dns)
		text = managed_with_proxy_dns(text, c->dns);
	write_conf(text);
	replace_done(CONF_PATH);
	exchange();
}

/* Whether it can be the address of a resolver. One of the link is of no use
 * without the link.
 */
static bool one_host(const struct ip *ip)
{
	const struct in6_addr *a = (const void *)ip;
	const __u32 v4 = ntohl(a->s6_addr32[3]);

	if (is_v4(ip))
		return v4 >> 24 && v4 >> 24 != 127 && v4 < 0xe0000000;
	return !IN6_IS_ADDR_UNSPECIFIED(a) && !IN6_IS_ADDR_LOOPBACK(a) &&
	       !IN6_IS_ADDR_MULTICAST(a) && !IN6_IS_ADDR_LINKLOCAL(a);
}

static void read_dns(const char *value, char dns[INET6_ADDRSTRLEN])
{
	struct ip ip;

	if (!ip_parse(value, &ip) || !one_host(&ip))
		fail_with(SYNTAX);
	strscpy(dns, ip_str(&ip), INET6_ADDRSTRLEN);
}

/* The same, or one that is asked by TLS or HTTPS. */
static void read_resolver(const char *value, char *dns, size_t size)
{
	const char *host = platform_resolver(value);
	struct ip ip;

	if (!host) {
		read_dns(value, dns);
		return;
	}
	if (strlen(value) >= size || (ip_parse(host, &ip) && !one_host(&ip)))
		fail_with(SYNTAX);
	strscpy(dns, value, size);
}

/* What is not said stays as it is. */
static void set_options(void)
{
	int lan = -1, check = -1, *which;
	char dns[INET6_ADDRSTRLEN] = "", *value;
	struct common common;
	const char *word;

	while (next_line(&word, &value)) {
		if (!strcmp(word, "proxy-dns") && !*dns) {
			read_dns(value, dns);
			continue;
		}
		which = !strcmp(word, "lan")	       ? &lan :
			!strcmp(word, "network-check") ? &check :
							 NULL;
		if (!which || *which >= 0 ||
		    (strcmp(value, "on") && strcmp(value, "off")))
			fail_with(SYNTAX);
		*which = !strcmp(value, "on");
	}
	replace_alone();
	if (check >= 0)
		set_network_check(check);
	common = common_now();
	if (lan >= 0)
		common.lan = lan;
	if (*dns)
		strscpy(common.dns, dns, sizeof(common.dns));
	set_common(&common);
}

/* ---- the server ---- */

static void show_server(void)
{
	struct server server;

	fputs("{\"t\":\"server\",\"host\":", stdout);
	if (!server_now()) {
		puts("null,\"dns\":null,\"dns-resolver\":null}");
		return;
	}
	managed_says(&now, &server);
	app_string(server.host);
	printf(",\"port\":%s,\"method\":\"2022-blake3-aes-256-gcm\",\"key\":\"%s\",\"dns\":",
	       server.port, strcmp(server.key, APP_KEY) ? "module" : "app");
	app_string(*server.dns ? server.dns : NULL);
	fputs(",\"dns-resolver\":", stdout);
	app_string(*server.dns_resolver ? server.dns_resolver : NULL);
	puts("}");
}

/* What the user has typed. The name or the address stands in the configuration
 * as it is here, so it may have nothing in it that means something there.
 */
static void read_server(struct server *server, char key[KEY_TEXT + 1])
{
	const char *word, *host;
	char name[256];
	struct ip ip;
	__u16 port;
	char *value, *end;
	unsigned long n;

	*server = (struct server){ .key = APP_KEY };
	key[0] = '\0';
	while (next_line(&word, &value)) {
		if (!strcmp(word, "host") && !*server->host &&
		    strlen(value) < sizeof(server->host) &&
		    (ip_parse(value, &ip) || parse_domain(value, name))) {
			strscpy(server->host, value, sizeof(server->host));
		} else if (!strcmp(word, "port") && !*server->port) {
			n = strtoul(value, &end, 10);
			port = n;
			if (*end || !port || port != n)
				fail_with(SYNTAX);
			sprintf(server->port, "%u", port);
		} else if (!strcmp(word, "dns") && !*server->dns) {
			read_resolver(value, server->dns, sizeof(server->dns));
		} else if (!strcmp(word, "dns-resolver") &&
			   !*server->dns_resolver) {
			read_dns(value, server->dns_resolver);
		} else if (!strcmp(word, "key") && !*key &&
			   conf_good_key(value)) {
			strscpy(key, value, KEY_TEXT + 1);
		} else {
			fail_with(SYNTAX);
		}
	}
	if (!*server->host || !*server->port || !*key)
		fail_with(SYNTAX);
	if (ip_parse(server->host, &ip))
		*server->dns = '\0';
	host = platform_resolver(server->dns);
	if (!host || ip_parse(host, &ip))
		*server->dns_resolver = '\0';
}

#define KEY_NEW APP_KEY ".new"

static void need_app(void)
{
	struct stat dir;

	if (!unlocked())
		fail_with(LOCKED);
	if (lstat(APP_DIR, &dir) || !S_ISDIR(dir.st_mode))
		fail_with(NO_APP);
}

/* As the app itself would have written it. */
static void write_key(const char *key)
{
	char label[256];
	struct stat dir;
	ssize_t n;
	int fd;

	if (lstat(APP_DIR, &dir))
		die("the key: %s", strerror(errno));
	n = lgetxattr(APP_DIR, "security.selinux", label, sizeof(label));
	unlink(KEY_NEW);
	fd = open(KEY_NEW, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
		  0600);
	if (fd < 0 || dprintf(fd, "%s\n", key) != KEY_TEXT + 1 ||
	    (n > 0 && fsetxattr(fd, "security.selinux", label, n, 0)) ||
	    fchown(fd, dir.st_uid, dir.st_gid) || fsync(fd))
		die("the key: %s", strerror(errno));
	close(fd);
}

static void key_done(void)
{
	if (rename(KEY_NEW, APP_KEY))
		die("the key: %s", strerror(errno));
}

/* The one before is still there as FILE.old. */
static void keep_old(void)
{
	unlink(CONF_PATH ".old");
	if (link(CONF_PATH, CONF_PATH ".old"))
		die(CONF_PATH ".old: %s", strerror(errno));
}

/* A configuration with this server and its key, in the place of the one before,
 * which may be none. What it says besides stays.
 */
static void put_server(const struct server *server, const char *key)
{
	const bool was = read_now(), edit = was && managed(&now);
	const struct common common = common_now();
	const struct conf_out *before = server_now();
	struct entries all = {};
	char *text;

	if (was && !edit && !managed_can(&now))
		fail_with(CUSTOM);
	need_app();
	if (edit) {
		text = managed_edit(text_now(), &now, server, common.proxy);
		write_conf(text);
	} else {
		write_conf(managed_new(was ? &now : NULL, server, &common));
		managed_import(was ? &now : NULL, add_entry, &all);
		write_lists(&all);
	}
	write_key(key);
	if (was && !edit)
		keep_old();
	if (!edit)
		lists_done();
	key_done();
	replace_done(CONF_PATH);
	unlink(DEFAULT_PATH);
	exchange();
	if (before && strcmp(before->key, APP_KEY) && unlink(before->key))
		pr_warn("%s: %s", before->key, strerror(errno));
}

static void set_server(void)
{
	struct server server;
	char key[KEY_TEXT + 1];

	read_server(&server, key);
	replace_alone();
	put_server(&server, key);
	explicit_bzero(key, sizeof(key));
}

/* The same server, with its key where only an unlocked phone has it. */
static void adopt_server(void)
{
	struct server server;
	const struct conf_out *o;
	char key[KEY_TEXT + 1];
	const char *why;

	replace_alone();
	o = server_now();
	need_server();
	/* one of several */
	if (!o)
		fail_with(CUSTOM);
	if (managed(&now) && !strcmp(o->key, APP_KEY))
		return;
	if (!conf_read_key(o->key, key, &why))
		die("the key: %s", why);
	managed_says(&now, &server);
	server.key = APP_KEY;
	put_server(&server, key);
	explicit_bzero(key, sizeof(key));
}

static void test_server(void)
{
	struct server server;
	char key[KEY_TEXT + 1];
	enum trial came;
	int ms;

	read_server(&server, key);
	came = trial(&server, key, &ms, reason);
	explicit_bzero(key, sizeof(key));
	if (came != TRIAL_OK)
		fail_with(UNRESOLVED + (came - TRIAL_UNRESOLVED));
	printf("{\"t\":\"test\",\"ok\":true,\"ms\":%d}\n", ms);
}

/* ---- after an update ---- */

void app_renew(void)
{
	struct entries all = {};
	char *text;

	if (!there(CONF_PATH) || !check_good(CONF_PATH))
		return;
	replace_alone();
	if (!read_now())
		return;
	text = text_now();
	if (!managed_before(&now, text)) {
		free(text);
		return;
	}
	write_conf(managed_renewed(text));
	free(text);
	managed_import(&now, add_entry, &all);
	write_lists(&all);
	keep_old();
	lists_done();
	replace_done(CONF_PATH);
	pr_notice(
		"the configuration is as this version writes it, the one before is %s",
		CONF_PATH ".old");
}

/* ---- on and off ---- */

/* A stop that comes while this takes its time is later than this, and holds: so
 * what is wanted is written first, and nothing here writes it again.
 */
static void go(enum wanted want)
{
	const bool runs = service_pid();
	bool up;

	need_server();
	if (!runs && service_down())
		fail_with(DOWN);
	wanted.was = service_wanted();
	wanted.want = want;
	wanted.open = !runs;
	service_want(want);
	if (runs && wanted.was != want) {
		up = service_exchange();
	} else if (runs) {
		up = service_wait();
	} else {
		blame = KERNEL;
		prog_check_kernel();
		blame = CONFIG;
		if (!check_good(CONF_PATH))
			exit(EXIT_FAILURE);
		wanted.open = false;
		blame = DOWN;
		up = service_start() && service_wait();
	}
	if (!up)
		fail_with(service_wanted() == WANT_OFF ? STOPPED : TIMEOUT);
}

static void start(void)
{
	go(WANT_ON);
}

static void hold(void)
{
	go(WANT_HOLD);
}

static void stop(void)
{
	service_want(WANT_OFF);
	service_stop();
}

static void clear_flows(void)
{
	if (!prog_there())
		return;
	prog_clear(since_start());
	app_refusals_clear();
}

static void state(void)
{
	show_state(false);
}

/* The user may have chosen another language for the app meanwhile. */
static void state_follow(void)
{
	show_state(true);
	shown_language();
}

/* and the list of modules should have the same */
static void show_language(void)
{
	printf("{\"t\":\"language\",\"tag\":\"%s\"}\n",
	       language_tag(language_now()));
	fflush(stdout);
	shown_language();
}

void app_command(char **argv)
{
	static const struct {
		const char *words[2];
		void (*run)(void);
		const char *noted; /* if it changes something */
	} commands[] = {
		{ { "state" }, state, NULL },
		{ { "state", "--follow" }, state_follow, NULL },
		{ { "language" }, show_language, NULL },
		{ { "routes" }, show_routes, NULL },
		{ { "routes", "set" }, set_routes, "app routes set" },
		{ { "options" }, show_options, NULL },
		{ { "options", "set" }, set_options, "app options set" },
		{ { "server" }, show_server, NULL },
		{ { "server", "set" }, set_server, "app server set" },
		{ { "server", "adopt" }, adopt_server, "app server adopt" },
		{ { "server", "test" }, test_server, NULL },
		{ { "start" }, start, "app start" },
		{ { "stop" }, stop, "app stop" },
		{ { "hold" }, hold, "app hold" },
		{ { "remove" }, remove_module, "app remove" },
		{ { "rules" }, show_rules, NULL },
		{ { "packages" }, show_packages, NULL },
		{ { "flows", "--follow" }, show_app_flows, NULL },
		{ { "flows", "clear" }, clear_flows, NULL },
	};
	size_t i;

	self = getpid();
	atexit(say_failure);
	for (i = 0; i < ARRAY_SIZE(commands); i++) {
		if (!argv[0] || strcmp(argv[0], commands[i].words[0]) ||
		    !commands[i].words[1] != !argv[1] ||
		    (argv[1] &&
		     (strcmp(argv[1], commands[i].words[1]) || argv[2])))
			continue;
		if (commands[i].noted)
			note_command(commands[i].noted);
		commands[i].run();
		done();
		return;
	}
	die("unknown command");
}
