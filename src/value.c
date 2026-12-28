// SPDX-License-Identifier: GPL-2.0-or-later
/* What the words of the configuration file say: see value.h. */
#define pr_fmt(...) "config: " __VA_ARGS__
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include "address.h"
#include "lex.h"
#include "value.h"

/* UserHandle.java: a user has this many numbers for apps, in 32 bits with sign */
#define USER_MAX (0x7fffffff / 100000)

bool parse_net(const char *s, struct net *net)
{
	char buf[WORD_MAX], *slash;
	unsigned int bits, i;
	__u32 len;

	snprintf(buf, sizeof(buf), "%s", s);
	slash = strchr(buf, '/');
	if (slash)
		*slash = '\0';
	if (!ip_parse(buf, &net->ip))
		return false;
	net->v4 = !strchr(buf, ':');
	bits = net->v4 ? 32 : 128;
	len = bits;
	if (slash && (!parse_number(slash + 1, &len) || len > bits))
		return false;
	net->len = len;
	for (i = net->v4 ? 96 + len : len; i < 128; i++)
		if (ntohl(net->ip.a[i / 32]) & 1u << (31 - i % 32))
			return false;
	return true;
}

bool parse_endpoint(const char *s, struct endpoint *e)
{
	char buf[WORD_MAX], *host = buf, *port = NULL;
	__u16 p = 53;

	snprintf(buf, sizeof(buf), "%s", s);
	if (buf[0] == '[') {
		host = buf + 1;
		port = strchr(host, ']');
		if (!port)
			return false;
		*port++ = '\0';
		if (!strchr(host, ':') || (*port && *port != ':'))
			return false;
		port = *port ? port + 1 : NULL;
	} else {
		port = strchr(buf, ':');
		if (port && strchr(port + 1, ':'))
			port = NULL;
		if (port)
			*port++ = '\0';
	}
	if (port && !parse_port(port, &p))
		return false;
	e->port = htons(p);
	e->pad = 0;
	return ip_parse(host, &e->ip);
}

bool parse_domain(const char *s, char *name)
{
	size_t n = strlen(s), i, label = 0;

	if (n && s[n - 1] == '.')
		n--;
	if (!n || n > 253)
		return false;
	for (i = 0; i < n; i++) {
		char c = s[i];

		if (c >= 'A' && c <= 'Z')
			c += 'a' - 'A';
		if (c == '.') {
			if (!label)
				return false;
			label = 0;
		} else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			   c == '-' || c == '_') {
			if (++label > 63)
				return false;
		} else {
			return false;
		}
		name[i] = c;
	}
	name[n] = '\0';
	return label;
}

bool parse_app(const char *s, struct app_bits *app)
{
	static const char letters[] =
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._";
	size_t n = strspn(s, letters);
	__u32 user;

	*app = (struct app_bits){ .user = -1 };
	if (!n || (s[n] && s[n] != '@'))
		return false;
	if (s[n]) {
		if (!parse_number(s + n + 1, &user) || user > USER_MAX)
			return false;
		app->user = user;
	}
	app->name = lex_strdup(s);
	app->name[n] = '\0';
	return true;
}

__u32 user_id(const char *s)
{
	struct passwd *pw = getpwnam(s);
	__u32 id;

	if (pw)
		return pw->pw_uid;
	if (!parse_number(s, &id))
		lex_fail("failed to resolve user '%s'", s);
	return id;
}

__u32 group_id(const char *s)
{
	struct group *gr = getgrnam(s);
	__u32 id;

	if (gr)
		return gr->gr_gid;
	if (!parse_number(s, &id))
		lex_fail("failed to resolve group '%s'", s);
	return id;
}

/* What the kernel lets an interface be called, net/core/dev.c:dev_valid_name()
 * and __dev_alloc_name(): a % never stays, and \xa0 is a space to it.
 */
static bool interface_name(const char *s)
{
	return *s && strlen(s) < IF_NAMESIZE && !strpbrk(s, "/:%\v\f\xa0") &&
	       strcmp(s, ".") && strcmp(s, "..");
}

void check_ifname(const char *s, bool wildcard)
{
	size_t n = strcspn(s, "*?[]");

	if (!interface_name(s))
		lex_fail("%s: not an interface name", s);
	if (!s[n])
		return;
	if (!wildcard)
		lex_fail(
			"%s: expected the name of one interface, without wildcards",
			s);
	if (strcmp(s + n, "*"))
		lex_fail("%s: the only wildcard is a * at the end", s);
	if (!n)
		lex_fail("*: expected the beginning of the names before it");
}
