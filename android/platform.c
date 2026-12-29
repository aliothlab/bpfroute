// SPDX-License-Identifier: GPL-2.0-or-later
/* An Android phone: see src/platform.h. */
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
	/* resolver/ asks for the servers, and says it in the file for hosts(5)
	 */
	{ "client", "resolver" },
	{},
};

/* android_filesystem_config.h: AID_CLAT translates packets that were judged
 * before it had them, AID_NETWORK_STACK looks whether a network leads anywhere.
 * Then the page on which one signs in to a network, with the services of Google
 * and without. See README.md for what each one is for.
 */
const struct essential essential[] = {
	{ "uid", "1029" },
	{ "uid", "1073" },
	{ "app", "com.google.android.captiveportallogin" },
	{ "app", "com.android.captiveportallogin" },
	{},
};

/* The app of APP_KEY, which has its own user. */
bool platform_owns_key(__u32 uid)
{
	return uid >= FIRST_APP;
}

/* Not before the phone was unlocked, or not until the app has it again. */
bool platform_key_comes(const char *file)
{
	return !strcmp(file, APP_KEY) && access(file, F_OK);
}

/* resolver/ asks these: tls://HOST[:PORT] as RFC 7858 has it, and
 * https://HOST[:PORT]/PATH as RFC 8484.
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
	/* a file cannot have the others in a word */
	return *end == (tls ? '\0' : '/') &&
			       !end[strcspn(end, " \t\r\n{}(),=#&|>\"\\")] ?
		       host :
		       NULL;
}

/* What else has rules here is known, so these are not for the user to choose.
 */
void platform_defaults(struct conf *c)
{
	c->mark_tproxy = MARK;
	c->rule_priority = PRIORITY;
	c->rule_table = TABLE;
}
