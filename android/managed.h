/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The configuration as the app of the phone keeps it: one server, a list of
 * apps for each thing that can be done with one, and what every phone needs. A
 * file that somebody has written can have more rules between; what it must have
 * is here.
 */
#ifndef MANAGED_H
#define MANAGED_H

#include <stdbool.h>
#include <arpa/inet.h>
#include <linux/types.h>

struct conf;

/* the sets of apps, in the order in which their rules stand */
enum { LIST_BLOCK, LIST_LAN, LIST_DIRECT, LIST_PROXY, LISTS };
extern const char *const list_words[LISTS];
/* what final and the lists for them lead to */
#define OUT_DIRECT "direct"
#define OUT_PROXY "proxy"
/* what says who is asked for the server, if not those that OUT_DIRECT asks */
#define OUT_RESOLVER "server-dns"
/* and who for the name of that one, if it has one */
#define OUT_BOOTSTRAP "server-dns-resolver"

/* What kind of rule this is: RULE_* of bpf/android.h. set: that of an app_set,
 * if this is of it and of nothing else, or -1.
 */
int managed_kind(const struct conf *c, int route, int *set);

/* Whether it has all that is needed. */
bool managed(const struct conf *c);
/* The same, but as this program wrote it until v0.1.0-171: all that is the
 * system's was direct, and so were some apps that nobody had chosen; or until
 * v0.1.0-180, when the LAN was open to all that go by the proxy. text: the
 * file.
 */
bool managed_before(const struct conf *c, const char *text);
/* Whether this program wrote the file for the app, whatever else was put into
 * it.
 */
bool managed_written(const char *path);
/* The text of such a file as it is written now. */
char *managed_renewed(const char *text);
/* The outbound that a server of the user is for, or -1. */
int managed_server(const struct conf *c);
/* Whether one that is not could be written so, with the same meaning. */
bool managed_can(const struct conf *c);
/* What becomes of an app that no list has. */
bool managed_default_proxy(const struct conf *c);
/* Whether what goes by the proxy may still reach the devices of the LAN. */
bool managed_lan(const struct conf *c);
/* The first that is asked for the names of what goes by the proxy, or NULL if
 * nobody is.
 */
const char *managed_proxy_dns(const struct conf *c);
/* The text of a file that is managed, where that is so or not, and where this
 * one alone is asked. text is given back.
 */
char *managed_with_lan(char *text, bool lan);
char *managed_with_proxy_dns(char *text, const char *address);

/* The file of a list. */
const char *managed_list(int list);
/* What the user has chosen for all apps. As long as there is no configuration
 * to say it a file does, a line for each: where that goes which no list has,
 * "lan" if that is open, and the address of who knows the names of what goes by
 * the proxy.
 */
#define DEFAULT_PATH CONF_DIR "/default"

struct common {
	bool proxy, lan;
	char dns[INET6_ADDRSTRLEN]; /* empty: nobody */
};

/* who that is unless the user names another one */
#define PROXY_DNS "1.1.1.1"

struct server {
	char host[256];
	char port[8];
	/* who is asked where it is, an address or as platform_resolver() has
	 * it; then who is asked where that one is; empty: those of the network
	 */
	char dns[256];
	char dns_resolver[INET6_ADDRSTRLEN];
	const char *key; /* the path of its file */
};

/* The one that is there. */
void managed_says(const struct conf *c, struct server *server);
/* A whole file. was: what the rest is taken from, or NULL. */
char *managed_new(const struct conf *was, const struct server *server,
		  const struct common *common);
/* The text of c, which is managed, with these in it. server may be NULL. */
char *managed_edit(char *text, const struct conf *c,
		   const struct server *server, bool proxy);
/* Each app that a rule of one that can be written so names, with the list that
 * it comes to. One without a user is there once for each user of the phone.
 * What nobody had chosen is left out. Without a file, those of the lists that
 * are there.
 */
void managed_import(const struct conf *was,
		    void (*each)(void *ctx, int list, const char *name,
				 int user),
		    void *ctx);

#endif
