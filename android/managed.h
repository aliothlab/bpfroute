/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Configuration files managed by the app: one server, a list of apps for each
 * action, and the rules that every phone needs. The user may add rules to the
 * file, as long as these parts are present.
 */
#ifndef MANAGED_H
#define MANAGED_H

#include <stdbool.h>
#include <arpa/inet.h>
#include <linux/types.h>

struct conf;

/* App sets, in the order of their rules. The first one has no rule, because its
 * apps are also in LIST_BLOCK, see no_network.c.
 */
enum { LIST_NO_NETWORK, LIST_BLOCK, LIST_LAN, LIST_DIRECT, LIST_PROXY, LISTS };
extern const char *const list_words[LISTS];
/* outbounds used by final and by the lists */
#define OUT_DIRECT "direct"
#define OUT_PROXY "proxy"
/* outbound that resolves the server name, if it is not resolved through
 * OUT_DIRECT
 */
#define OUT_RESOLVER "server-dns"
/* outbound that resolves the host name of an encrypted resolver */
#define OUT_BOOTSTRAP "server-dns-resolver"

/* Type of a rule, RULE_* in bpf/android.h. set: index of the app set if that is
 * the only condition of the rule, or -1.
 */
int managed_kind(const struct conf *c, int route, int *set);

/* Whether the configuration has all required parts. */
bool managed(const struct conf *c);
/* Same for files of older versions. Up to v0.1.0-171, all system traffic and
 * some apps were direct by default. Up to v0.1.0-180, the LAN was accessible to
 * proxied apps. text: content of the file.
 */
bool managed_before(const struct conf *c, const char *text);
/* Whether the file was written for the app, even if it has been modified. */
bool managed_written(const char *path);
/* Upgrade such a file to the current format. Returns the new text. */
char *managed_renewed(const char *text);
/* Index of the outbound for the server, or -1. */
int managed_server(const struct conf *c);
/* Whether a file that is not managed can be converted without changing its
 * meaning.
 */
bool managed_can(const struct conf *c);
/* Whether apps that are not in a list use the proxy. */
bool managed_default_proxy(const struct conf *c);
/* Whether proxied apps can access the LAN. */
bool managed_lan(const struct conf *c);
/* First resolver for proxied apps, or NULL if there is none. */
const char *managed_proxy_dns(const struct conf *c);
/* Change LAN access or the resolver for proxied apps in a managed file. text is
 * freed. Returns the new text.
 */
char *managed_with_lan(char *text, bool lan);
char *managed_with_proxy_dns(char *text, const char *address);

/* Path of the file of a list. */
const char *managed_list(int list);
/* Call each() for all apps in this file. Apps without a user are passed once
 * for each user. Returns false and sets errno if the file cannot be read.
 */
typedef void managed_app_fn(void *ctx, int list, const char *name, int user);
bool managed_apps_in(int list, managed_app_fn *each, void *ctx);
/* Global settings. They are kept in a file until a configuration exists, one
 * per line: the default outbound, "lan" if LAN access is allowed, and the
 * resolver for proxied apps.
 */
#define DEFAULT_PATH CONF_DIR "/default"

struct common {
	bool proxy, lan;
	char dns[INET6_ADDRSTRLEN]; /* empty if there is none */
};

/* default resolver for proxied apps */
#define PROXY_DNS "1.1.1.1"

struct server {
	char host[256];
	char port[8];
	/* resolver for the server name: an address or a URL accepted by
	 * platform_resolver(), and the resolver for the host in that URL.
	 * Empty: resolvers of the network.
	 */
	char dns[256];
	char dns_resolver[INET6_ADDRSTRLEN];
	const char *key; /* path of the key file */
};

/* Read the current server. */
void managed_says(const struct conf *c, struct server *server);
/* Create a new file. was: configuration to copy settings from, or NULL. */
char *managed_new(const struct conf *was, const struct server *server,
		  const struct common *common);
/* Change the server, unless it is NULL, and the default outbound in the text of
 * the managed configuration c.
 */
char *managed_edit(char *text, const struct conf *c,
		   const struct server *server, bool proxy);
/* Like managed_apps_in() for all apps in the rules of a configuration that can
 * be converted. An app may be in several lists, of which the first one applies.
 * Apps added by default in older versions are omitted. If was is NULL, the
 * existing list files are read.
 */
void managed_import(const struct conf *was, managed_app_fn *each, void *ctx);

#endif
