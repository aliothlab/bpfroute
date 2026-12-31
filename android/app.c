// SPDX-License-Identifier: GPL-2.0-or-later
/* See app.h. Commands that modify files read and check the complete input
 * first. The new files are written next to the current ones, which are replaced
 * at the end.
 */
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

/* Error codes, and additional information for the log. The latter does not
 * contain addresses or keys, unlike the messages printed before.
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
	/* same order as enum trial */
	UNRESOLVED,
	UNREACHABLE,
	SILENT,
	TIMEOUT,
	NOTHING,
};

static const struct {
	const char *word, *text;
} failures[] = {
	[FAILED] = { "failed", "failed, see bpfroute log" },
	[SYNTAX] = { "syntax", "invalid or incomplete input" },
	[TOO_MANY] = { "too-many", "too many apps" },
	[NO_SERVER] = { "no-server", "no server configured" },
	[CUSTOM] = { "custom",
		     "the configuration was changed manually and has additional rules" },
	[CONFIG] = { "config", "invalid configuration" },
	[NO_APP] = { "no-app", "the data directory of the app does not exist" },
	[LOCKED] = { "locked", "the phone has not been unlocked since boot" },
	[DOWN] = { "down", "init does not know the service" },
	[KERNEL] = { "kernel", "the kernel is not supported" },
	[STOPPED] = { "stopped", "stopped by another command" },
	[UNRESOLVED] = { "unresolved", "failed to resolve the server name" },
	[UNREACHABLE] = { "unreachable", "failed to connect to the server" },
	[SILENT] = { "silent", "no response from the server with this key" },
	[TIMEOUT] = { "timeout",
		      "not completed within 30 seconds, still in progress" },
};

/* code reported if the program exits now */
static enum failure blame;
/* additional reason, or empty */
static char reason[REASON_MAX];
static pid_t self;
/* Output that was changed before it was known whether the command succeeds. */
static struct {
	bool open;
	enum wanted was, want;
} wanted;

/* Registered with atexit(). Child processes use _exit(). */
static void say_failure(void)
{
	if (getpid() != self)
		return;
	if (wanted.open && service_wanted() == wanted.want)
		service_want(wanted.was);
	if (blame == NOTHING)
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
	blame = NOTHING;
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
			n = 1; /* invalid UTF-8, a name can contain any bytes */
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

/* ---- current configuration ---- */

static struct conf now;

static bool there(const char *path)
{
	return !access(path, F_OK);
}

/* Returns false if there is none. */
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

/* Returns LISTS if there is none with this name. */
static int find_list(const char *word)
{
	int list = 0;

	while (list < LISTS && strcmp(word, list_words[list]))
		list++;
	return list;
}

static struct common common_now(void)
{
	struct common c = { .list = LIST_PROXY, .dns = PROXY_DNS };
	char word[64];
	struct ip ip;
	FILE *f;

	if (read_now()) {
		c.list = managed_default(&now);
		snprintf(c.dns, sizeof(c.dns), "%s",
			 managed_proxy_dns(&now) ?: "");
		return c;
	}
	f = fopen(DEFAULT_PATH, "re");
	while (f && fgets(word, sizeof(word), f)) {
		word[strcspn(word, "\n")] = '\0';
		if (ip_parse(word, &ip))
			snprintf(c.dns, sizeof(c.dns), "%s", ip_str(&ip));
		else if (find_list(word) < LIST_LAN)
			c.list = find_list(word);
	}
	if (f)
		fclose(f);
	return c;
}

static void write_common(const struct common *c)
{
	char text[32 + sizeof(c->dns)];

	snprintf(text, sizeof(text), "%s\n%s\n", list_words[c->list], c->dns);
	replace_write(DEFAULT_PATH, text, strlen(text));
}

/* ---- outbounds of apps ---- */

#define NO_LIST -1

struct entry {
	char name[256]; /* as in the lists, including the user */
	int list; /* of the outbound, or NO_LIST */
	bool lan; /* in LIST_LAN */
};

struct entries {
	struct entry *e;
	size_t n;
};

static struct entry *find_entry(const struct entries *all, const char *name)
{
	size_t i;

	for (i = 0; i < all->n; i++)
		if (!strcmp(all->e[i].name, name))
			return &all->e[i];
	return NULL;
}

static struct entry *new_entry(struct entries *all, const char *name)
{
	struct entry *e;

	if (!(all->n & (all->n - 1))) {
		all->e = reallocarray(all->e, all->n ? 2 * all->n : 1,
				      sizeof(*all->e));
		if (!all->e)
			die("out of memory");
	}
	e = &all->e[all->n++];
	*e = (struct entry){ .list = NO_LIST };
	strscpy(e->name, name, sizeof(e->name));
	return e;
}

/* If an app is in the lists of several outbounds, the first rule applies. */
static void add_entry(void *ctx, int list, const char *name, int user)
{
	struct entries *all = ctx;
	char full[sizeof(all->e->name)];
	struct entry *e;

	if (snprintf(full, sizeof(full), "%s@%d", name, user) >=
	    (int)sizeof(full))
		return;
	e = find_entry(all, full) ?: new_entry(all, full);
	if (list == LIST_LAN)
		e->lan = true;
	else if (e->list == NO_LIST)
		e->list = list;
}

static bool in_list(const struct entry *e, int list)
{
	return list == LIST_LAN ? e->lan : e->list == list;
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
			if (in_list(&all->e[i], list))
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
	const char *comma = "";
	size_t i;

	managed_import(read_now() ? &now : NULL, add_entry, &all);
	printf("{\"t\":\"routes\",\"default\":\"%s\",\"apps\":[",
	       list_words[common_now().list]);
	for (i = 0; i < all.n; i++) {
		if (all.e[i].list == NO_LIST)
			continue;
		printf("%s{\"app\":\"%s\",\"route\":\"%s\"}", comma,
		       all.e[i].name, list_words[all.e[i].list]);
		comma = ",";
	}
	fputs("],\"lan\":[", stdout);
	comma = "";
	for (i = 0; i < all.n; i++) {
		if (!all.e[i].lan)
			continue;
		printf("%s\"%s\"", comma, all.e[i].name);
		comma = ",";
	}
	puts("]}");
}

/* Read a line of the form WORD VALUE. Returns false at the end of the input,
 * which must be marked by "end", so that truncated input is not accepted.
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

/* Returns the list whose outbound is the default. */
static int read_routes(struct entries *all)
{
	const char *word;
	struct app_bits app;
	int common = LISTS, list;
	struct entry *e;
	char *value;

	while (next_line(&word, &value)) {
		if (!strcmp(word, "default")) {
			list = find_list(value);
			if (common != LISTS || list >= LIST_LAN)
				fail_with(SYNTAX);
			common = list;
			continue;
		}
		list = find_list(word);
		if (list == LISTS || !parse_app(value, &app) || app.user < 0)
			fail_with(SYNTAX);
		e = find_entry(all, value);
		if (e && (list == LIST_LAN ? e->lan : e->list != NO_LIST))
			fail_with(SYNTAX);
		add_entry(all, list, app.name, app.user);
		free(app.name);
		if (all->n > APPS_MAX)
			fail_with(TOO_MANY);
	}
	if (common == LISTS)
		fail_with(SYNTAX);
	return common;
}

/* Apply new files, unless the service was stopped in the meantime. */
static void exchange(void)
{
	if (!service_pid())
		return;
	blame = TIMEOUT;
	if (!service_exchange() && service_wanted() != WANT_OFF)
		exit(EXIT_FAILURE);
	blame = FAILED;
}

/* text is freed. */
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
	int list = read_routes(&all);
	struct common common;
	bool other;

	replace_alone();
	if (!read_now()) {
		/* used by put_server() */
		write_lists(&all);
		common = common_now();
		common.list = list;
		write_common(&common);
		lists_done();
		replace_done(DEFAULT_PATH);
		return;
	}
	if (!managed(&now))
		fail_with(CUSTOM);
	other = list != managed_default(&now);
	write_lists(&all);
	if (other)
		write_conf(managed_edit(text_now(), &now, NULL, list));
	lists_done();
	if (other) {
		replace_done(CONF_PATH);
		exchange();
	} else {
		control_apps_changed();
	}
}

/* ---- global options ---- */

/* Android's connectivity check, see NetworkStackUtils.java. 0 disables it, any
 * other value enables it. A change applies to networks connected afterwards.
 */
#define CHECK "global", "captive_portal_mode"
#define CMD_WITHIN 5000 /* ms */

/* Returns 1 or 0, or -1 if the system does not respond. */
static int network_check(void)
{
	const char *const argv[] = { "cmd", "settings", "get", CHECK, NULL };
	char *said = cmd_says(argv, CMD_WITHIN);
	int on = said && *said ? strcmp(said, "0\n") != 0 : -1;

	free(said);
	return on;
}

static void set_network_check(bool on)
{
	const char *const put[] = { "cmd", "settings", "put", CHECK, "0", NULL };
	const char *const delete[] = { "cmd", "settings", "delete", CHECK,
				       NULL };

	free(cmd_says(on ? delete : put, CMD_WITHIN));
	if (network_check() != on)
		die("failed to change the system settings");
}

static void show_options(void)
{
	static const char *const words[] = { "null", "false", "true" };
	const struct common c = common_now();

	printf("{\"t\":\"options\",\"network-check\":%s,\"proxy-dns\":",
	       words[network_check() + 1]);
	if (*c.dns)
		printf("\"%s\"}\n", c.dns);
	else
		puts("null}");
}

static void set_proxy_dns(const char *dns)
{
	struct common common = common_now();

	if (!strcmp(dns, common.dns))
		return;
	if (!read_now()) {
		strscpy(common.dns, dns, sizeof(common.dns));
		write_common(&common);
		replace_done(DEFAULT_PATH);
		return;
	}
	if (!managed(&now))
		fail_with(CUSTOM);
	write_conf(managed_with_proxy_dns(text_now(), dns));
	replace_done(CONF_PATH);
	exchange();
}

/* Whether this can be the address of a resolver. Link-local addresses are not
 * supported, because the interface is not known.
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

/* Same, but also accepts encrypted resolvers. */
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

/* Options that are not specified are not changed. */
static void set_options(void)
{
	char dns[INET6_ADDRSTRLEN] = "", *value;
	const char *word;
	int check = -1;

	while (next_line(&word, &value)) {
		if (!strcmp(word, "proxy-dns") && !*dns) {
			read_dns(value, dns);
			continue;
		}
		if (strcmp(word, "network-check") || check >= 0 ||
		    (strcmp(value, "on") && strcmp(value, "off")))
			fail_with(SYNTAX);
		check = !strcmp(value, "on");
	}
	replace_alone();
	if (check >= 0)
		set_network_check(check);
	if (*dns)
		set_proxy_dns(dns);
}

/* ---- server ---- */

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

/* Read and validate user input. The name is written to the configuration, so it
 * must not contain characters with a special meaning.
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

/* Write the key file with the owner and permissions of the app. */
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

/* The previous file is kept as FILE.old. */
static void keep_old(void)
{
	unlink(CONF_PATH ".old");
	if (link(CONF_PATH, CONF_PATH ".old"))
		die(CONF_PATH ".old: %s", strerror(errno));
}

/* Write a configuration with this server and its key. Other settings of the
 * previous configuration, if any, are kept.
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
		text = managed_edit(text_now(), &now, server, common.list);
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

/* Move the key of the current server to the storage of the app. */
static void adopt_server(void)
{
	struct server server;
	const struct conf_out *o;
	char key[KEY_TEXT + 1];
	const char *why;

	replace_alone();
	o = server_now();
	need_server();
	/* there are several */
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

/* ---- settings of older versions ---- */

/* Whether a new file is valid and can be changed by the app. */
static bool good_and_managed(const char *path)
{
	static struct conf c;

	if (!check_good(path))
		return false;
	check_read(path, &c);
	return managed(&c);
}

/* Before, an app could be rejected without being marked in the system, see
 * no_network.c.
 */
static void renew_lists(void)
{
	if (rename(BLOCK_LIST, managed_list(LIST_NO_NETWORK)) &&
	    errno != ENOENT)
		die(BLOCK_LIST ": %s", strerror(errno));
}

void app_renew(void)
{
	char *text;

	replace_alone();
	if (!there(CONF_PATH)) {
		renew_lists();
		return;
	}
	text = managed_renewed(text_now());
	if (!text)
		return;
	replace_write(CONF_PATH, text, strlen(text));
	free(text);
	/* the user may have removed parts that it needs */
	if (!good_and_managed(CONF_PATH ".new")) {
		unlink(CONF_PATH ".new");
		note("%s was changed by hand and cannot be converted to the format of this version",
		     CONF_PATH);
		return;
	}
	keep_old();
	renew_lists();
	replace_done(CONF_PATH);
	note("converted the configuration to the format of this version, the previous one is %s",
	     CONF_PATH ".old");
}

/* ---- start and stop ---- */

/* The requested state is written first and not modified afterwards, so that a
 * stop command that is run in the meantime takes effect.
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

/* The language of the app may have been changed in the meantime. */
static void state_follow(void)
{
	show_state(true);
	shown_language();
}

/* also update the description of the module */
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
		const char *noted; /* whether it has an effect */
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
