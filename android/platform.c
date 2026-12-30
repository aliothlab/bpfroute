// SPDX-License-Identifier: GPL-2.0-or-later
/* Android, see src/platform.h. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "address.h"
#include "lex.h"
#include "platform.h"
#include "value.h"
#include "bpf/android.h"

const struct missing missing[] = {
	{ "section", "inbound" },
	{ "section global", "lan" },
	{ "section global", "mark" },
	{ "section global", "rule" },
	{ "section global", "monitor" },
	{ "outbound", "owner" },
	{ "outbound", "oifname" },
	{ "outbound", "mark" },
	{ "outbound", "table" },
	{ "type", "tproxy" },
	{ "condition", "skuid" },
	{ "condition", "skgid" },
	{ "condition", "proc" },
	{ "condition", "unit" },
	{ "condition", "unix" },
	{ "condition", "iifname" },
	{ "condition", "inbound" },
	{ "condition", "smac" },
	{ "condition", "saddr" },
	/* the server name is resolved by resolver/ through the hosts file */
	{ "client", "resolver" },
	{},
};

/* android_filesystem_config.h: AID_CLAT sends translated packets that were
 * already routed before the translation, and AID_NETWORK_STACK runs the
 * connectivity check. The two apps show the login page of captive portals, with
 * and without Google services. See configuration.md for the reasons.
 */
const struct essential essential[] = {
	{ "uid", "1029" },
	{ "uid", "1073" },
	{ "app", "com.google.android.captiveportallogin" },
	{ "app", "com.android.captiveportallogin" },
	{},
};

/* The app owns APP_KEY. */
bool platform_owns_key(__u32 uid)
{
	return uid >= FIRST_APP;
}

/* The key is unavailable until the phone is unlocked or the app writes it
 * again.
 */
bool platform_key_comes(const char *file)
{
	return !strcmp(file, APP_KEY) && access(file, F_OK);
}

/* Supported by resolver/: tls://HOST[:PORT], RFC 7858, and
 * https://HOST[:PORT]/PATH, RFC 8484.
 */
const char *platform_resolver(const char *url)
{
	static char host[WORD_MAX], name[WORD_MAX];
	const bool tls = !strncmp(url, "tls://", 6);
	const char *at = url + (tls ? 6 : 8), *end;
	struct ip ip;
	char *rest;
	long port;

	if (!tls && strncmp(url, "https://", 8))
		return NULL;
	end = *at == '[' ? strchr(at, ']') : at + strcspn(at, ":/");
	if (!end || end - at >= WORD_MAX)
		return NULL;
	snprintf(host, sizeof(host), "%.*s", (int)(end - at), at);
	if (*at == '[') {
		memmove(host, host + 1, strlen(host));
		if (!ip_parse(host, &ip) || is_v4(&ip))
			return NULL;
		end++;
	} else if (strchr(host, ':') ||
		   (!ip_parse(host, &ip) && !parse_domain(host, name))) {
		return NULL;
	}
	if (*end == ':') {
		port = strtol(end + 1, &rest, 10);
		if (end[1] < '1' || end[1] > '9' || port > 65535)
			return NULL;
		end = rest;
	}
	/* other characters are not valid in a word of the configuration */
	return *end == (tls ? '\0' : '/') &&
			       !end[strcspn(end, " \t\r\n{}(),=#&|>\"\\")] ?
		       host :
		       NULL;
}

/* These values are fixed, as the rules of the system are known. */
void platform_defaults(struct conf *c)
{
	c->mark_tproxy = MARK;
	c->rule_priority = PRIORITY;
	c->rule_table = TABLE;
}
