/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The configuration as the app of the phone keeps it: one server, a list of apps for
 * each thing that can be done with one, and what every phone needs. A file that
 * somebody has written can have more rules between; what it must have is here.
 */
#ifndef MANAGED_H
#define MANAGED_H

#include <stdbool.h>
#include <linux/types.h>

struct conf;

/* the sets of apps, in the order in which their rules stand */
enum { LIST_BLOCK, LIST_LAN, LIST_DIRECT, LIST_PROXY, LISTS };
extern const char *const list_words[LISTS];
/* what final and the lists for them lead to */
#define OUT_DIRECT "direct"
#define OUT_PROXY "proxy"

/* What kind of rule this is: RULE_* of bpf/android.h. set: that of an app_set, if this
 * is of it and of nothing else, or -1.
 */
int managed_kind(const struct conf *c, int route, int *set);

/* Whether it has all that is needed. */
bool managed(const struct conf *c);
/* The same, but as this program wrote it until v0.1.0-171: all that is the system's
 * was direct, and so were some apps that nobody had chosen.
 */
bool managed_before(const struct conf *c);
/* The text of such a file as it is written now. */
char *managed_renewed(const char *text);
/* The outbound that a server of the user is for, or -1. */
int managed_server(const struct conf *c);
/* Whether one that is not could be written so, with the same meaning. */
bool managed_can(const struct conf *c);
/* What becomes of an app that no list has. */
bool managed_default_proxy(const struct conf *c);

/* The file of a list. */
const char *managed_list(int list);

struct server {
	char host[256];
	char port[8];
	const char *key; /* the path of its file */
};
/* A whole file. was: what the rest is taken from, or NULL. */
char *managed_new(const struct conf *was, const struct server *server,
		  bool proxy);
/* The text of a file that is managed, with these in it. server may be NULL. */
char *managed_edit(char *text, const struct server *server, bool proxy);
/* Each app that a rule of one that can be written so names, with the list that it
 * comes to. One without a user is there once for each user of the phone. What nobody
 * had chosen is left out. Without a file, those of the lists that are there.
 */
void managed_import(const struct conf *was,
		    void (*each)(void *ctx, int list, const char *name,
				 int user),
		    void *ctx);

#endif
